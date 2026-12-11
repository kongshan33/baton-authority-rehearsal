// Runs on the trusted rehearsal controller. Never install this entry point from the candidate.
import assert from 'node:assert/strict';
import { createHash, sign, verify } from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';
import {
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
  renameSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const [operation, state, repo, ...args] = process.argv.slice(2);
const config = JSON.parse(readFileSync(join(state, 'authority.json')));
const sha256 = (value) => createHash('sha256').update(value).digest('hex');
const git = (...argv) => execFileSync('git', ['-C', repo, ...argv], { maxBuffer: 8 << 20 });
const oid = (value) => assert.match(value, /^[0-9a-f]{40}$/);
const text = (...argv) =>
  git(...argv)
    .toString()
    .trim();
const read = (name) => readFileSync(join(state, name));
const serialize = (obj) => Buffer.from(JSON.stringify(obj));
const requireValid = (condition, reason) => {
  if (!condition) throw new Error(reason);
};

function binding(base, commit) {
  oid(base);
  oid(commit);
  requireValid(
    text('show', '-s', '--format=%P', commit) === base,
    'candidate must be a child of current base',
  );
  const tree = text('rev-parse', commit + '^{tree}');
  const policyHash = sha256(git('show', base + ':.baton/policy.json'));
  const contract = git('show', base + ':.baton/rehearsal-contract.json');
  const changed = git('diff', '--no-renames', '--name-only', '-z', base, commit)
    .toString()
    .split('\0')
    .filter(Boolean);
  // This rehearsal's only ordinary change is its implementation file. All control/unknown paths require review.
  const highRisk = changed.some((p) => p !== 'src/add.sh');
  return {
    project: config.project,
    ref: config.ref ?? 'refs/heads/main',
    base,
    commit,
    tree,
    contractHash: sha256(contract),
    policyHash,
    kernelTagObject: config.tagObject,
    kernelCommit: config.kernelCommit,
    highRisk,
  };
}

function admit(base, commit) {
  const expected = binding(base, commit);
  const receipt = JSON.parse(read(commit + '.receipt'));
  requireValid(
    verify(
      null,
      serialize(receipt.statement),
      read('ci.pub'),
      Buffer.from(receipt.signature, 'base64'),
    ),
    'invalid CI signature',
  );
  assert.deepEqual(receipt.statement.binding, expected);
  requireValid(receipt.statement.result === 'PASS', 'missing remote PASS');
  if (expected.highRisk)
    requireValid(
      verify(null, serialize(receipt.statement), read('reviewer.pub'), read(commit + '.approval')),
      'independent approval required',
    );
}

async function judge(base, commit, evidenceFile) {
  const bind = binding(base, commit);
  const kernel = (file) => import(pathToFileURL(join(config.kernel, 'apps/server/dist', file)));
  const { verifyCommitOffline } = await kernel('cli/verify.js');
  const { runGate3Check } = await kernel('gate/gate3.js');
  const { verifyEvidenceChain, chainGateCheckResults, GATE_RULE_PACK_VERSION } = await kernel(
    'domain/evidence-chain.js',
  );
  const check = verifyCommitOffline({ repoPath: repo, commit, baseRef: base });
  requireValid(
    check.ok && check.policyHash === bind.policyHash,
    'pinned Gate 1 or trailers rejected',
  );
  const body = git('log', '-1', '--format=%B', commit);
  const trailers = execFileSync('git', ['interpret-trailers', '--parse'], {
    input: body,
    encoding: 'utf8',
  });
  for (const key of [
    'Task',
    'Tree-Hash',
    'Policy-Hash',
    'Evidence-Digest',
    'Gates-Passed',
    'Reviewed-By',
  ]) {
    const lines = trailers.split('\n').filter((line) => line.startsWith('Baton-' + key + ':'));
    requireValid(lines.length === 1, 'missing or ambiguous final Baton trailer');
  }
  const contract = JSON.parse(git('show', base + ':.baton/rehearsal-contract.json'));
  const evidence = JSON.parse(readFileSync(evidenceFile));
  const chain = verifyEvidenceChain(evidence);
  requireValid(
    check.trailers.taskId === contract.task &&
      chain.ok &&
      chain.count > 0 &&
      chain.digest === check.trailers.evidenceDigest &&
      evidence.every((r) => r.taskId === contract.task) &&
      evidence.some(
        (r) =>
          r.candidateTreeHash === bind.tree &&
          r.specVersion === contract.specVersion &&
          r.policyHash === bind.policyHash &&
          r.checkSetVersion === contract.checkSetVersion &&
          r.gateLevel === 'GATE_3_SANDBOX_TEST' &&
          r.status === 'PASS',
      ),
    'local evidence binding rejected',
  );
  // Minimal, dependency-free rehearsal check set: protected base supplies inputs/expected outputs.
  // Only the candidate implementation blob enters the new read-only sandbox, with no inherited credentials.
  requireValid(
    contract.checks.length > 0 && /^100(644|755) blob /.test(text('ls-tree', commit, 'src/add.sh')),
    'missing checks or implementation',
  );
  const stage = realpathSync(mkdtempSync(join(tmpdir(), 'baton-remote-check-')));
  try {
    const program = join(stage, 'add.sh');
    writeFileSync(program, git('show', commit + ':src/add.sh'));
    const profile = [
      '(version 1)',
      '(deny default)',
      '(import "system.sb")',
      '(deny network*)',
      '(deny process-fork)',
      '(deny file-write*)',
      '(deny signal)',
      '(allow process-exec* (literal "/bin/bash"))',
      '(allow file-read-metadata)',
      '(allow sysctl-read)',
      '(allow file-read* (subpath "/System") (subpath "/usr/lib") (literal "/bin/bash") (literal "/dev/null") (literal ' +
        JSON.stringify(program) +
        '))',
    ].join('\n');
    const results = contract.checks.map((c) =>
      runGate3Check({
        ctx: {
          taskId: contract.task,
          attemptId: 'remote',
          candidateId: commit,
          candidateTreeHash: bind.tree,
          specVersion: contract.specVersion,
          checkSetVersion: contract.checkSetVersion,
          policyHash: bind.policyHash,
        },
        checkId: c.id,
        acceptanceItems: [
          { id: c.id, text: c.id, verify: { kind: 'acceptance_test', testTag: c.id } },
        ],
        runOnce: () => {
          const start = Date.now();
          const child = spawnSync(
            '/usr/bin/sandbox-exec',
            ['-p', profile, '/bin/bash', '--noprofile', '--norc', program, ...c.args],
            {
              cwd: stage,
              encoding: 'utf8',
              env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' },
              timeout: 3000,
              killSignal: 'SIGKILL',
              maxBuffer: 65536,
            },
          );
          const passed = child.status === 0 && !child.error && child.stdout === c.expected;
          return {
            exitCode: passed ? 0 : 1,
            durationMs: Date.now() - start,
            report: { passed: +passed, failed: +!passed, skipped: 0, executedTests: [c.id] },
          };
        },
      }),
    );
    requireValid(
      results.every((r) => r.status === 'PASS' && !r.flaky),
      'remote Gate 3 rejected',
    );
    const remote = chainGateCheckResults(results);
    const statement = {
      version: 1,
      binding: bind,
      task: contract.task,
      specVersion: contract.specVersion,
      checkSetVersion: contract.checkSetVersion,
      ruleVersion: GATE_RULE_PACK_VERSION,
      localChainHead: chain.digest,
      remoteChainHead: remote.at(-1).evidenceSha256,
      result: 'PASS',
    };
    const signature = sign(null, serialize(statement), read('ci.key')).toString('base64');
    const staging = mkdtempSync(join(state, 'receipt-'));
    try {
      writeFileSync(join(staging, 'signed'), JSON.stringify({ statement, signature, remote }));
      renameSync(join(staging, 'signed'), join(state, commit + '.receipt'));
    } finally {
      rmSync(staging, { recursive: true, force: true });
    }
  } finally {
    rmSync(stage, { recursive: true, force: true });
  }
}
try {
  if (operation === 'judge') await judge(...args);
  else if (operation === 'receive') {
    for (const line of readFileSync(0, 'utf8').trim().split('\n')) {
      const [base, commit, ref] = line.split(' ');
      if (ref === (config.ref ?? 'refs/heads/main')) admit(base, commit);
      else requireValid(ref.startsWith('refs/heads/proposals/'), 'unsupported receiver ref');
    }
  } else throw new Error('unknown operation');
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
}
