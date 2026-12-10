import { parseArgs } from 'node:util';
import { writeFile } from 'node:fs/promises';
import { analyzeFiles } from '../screening/analyze.js';
import { ingestCase, inspectCase, replayCase } from '../archive/case.js';
import { writeTrainingCapture } from '../capture/controller.js';
import { investigateCase } from '../archive/investigate.js';
import { compareCases } from '../archive/compare.js';
import { readSelectedFrames } from '../capture/describe.js';
import { buildPackage, verifyPackage, listDeliveries } from '../delivery/index.js';

const usage = `projection <operation> [options]
  capture --out <file> [--profile incident|clear|incomplete]
  analyze --capture <file> --symbols <file> --schedule <file>
  ingest  --archive <directory> --capture <file> --symbols <file> --schedule <file>
  inspect --archive <directory> --id <receipt>
  replay  --archive <directory> --id <receipt>
  investigate --archive <directory> --id <receipt> --screening <screening>
  compare --archive <directory> --before <receipt> --after <receipt>
  frames --capture <file> --offsets <comma-separated byte offsets>
  pack    --archive <directory> --id <receipt> --scope <scope.json> --out <package-directory>
          [--handover-out <handover-slip.json>]
  verify-package --package <package-directory>
          [--expect-receipt <receipt-id>] [--expect-scope <scope-digest>]
          [--expect-package <package-id>] [--receipt-out <verification-receipt.json>]
  deliveries --archive <directory>`;

const commands = {
  capture: { required: ['out'], optional: ['profile'] },
  analyze: { required: ['capture', 'symbols', 'schedule'], optional: [] },
  ingest: { required: ['archive', 'capture', 'symbols', 'schedule'], optional: [] },
  inspect: { required: ['archive', 'id'], optional: [] },
  replay: { required: ['archive', 'id'], optional: [] },
  investigate: { required: ['archive', 'id', 'screening'], optional: [] },
  compare: { required: ['archive', 'before', 'after'], optional: [] },
  frames: { required: ['capture', 'offsets'], optional: [] },
  pack: { required: ['archive', 'id', 'scope', 'out'], optional: ['handover-out'] },
  'verify-package': {
    required: ['package'],
    optional: ['expect-receipt', 'expect-scope', 'expect-package', 'receipt-out']
  },
  deliveries: { required: ['archive'], optional: [] }
};

function options(command, args) {
  const spec = Object.hasOwn(commands, command) ? commands[command] : null;
  if (!spec) throw new Error('unknown operation; use --help');
  const valid = Object.fromEntries([...spec.required, ...spec.optional].map(key =>
    [key, { type: 'string' }]));
  const { values, tokens } = parseArgs({ args, options: valid, tokens: true, strict: true });
  const names = new Set();
  for (const token of tokens) {
    if (names.has(token.name)) throw new Error(`duplicate option --${token.name}`);
    names.add(token.name);
  }
  for (const key of spec.required) {
    if (!values[key]) throw new Error(`missing --${key}`);
  }
  return values;
}

async function execute(command, values) {
  switch (command) {
    case 'capture':
      await writeTrainingCapture(values.out, values.profile);
      return { path: values.out, profile: values.profile ?? 'incident' };
    case 'analyze':
      return analyzeFiles(values);
    case 'ingest':
      return ingestCase(values.archive, values);
    case 'inspect':
      return inspectCase(values.archive, values.id);
    case 'replay':
      return replayCase(values.archive, values.id);
    case 'investigate':
      return investigateCase(values.archive, values.id, values.screening);
    case 'compare':
      return compareCases(values.archive, values.before, values.after);
    case 'frames': {
      const fields = values.offsets.split(',');
      if (fields.some(field => !/^(0|[1-9][0-9]*)$/.test(field))) {
        throw new TypeError('offsets must be decimal byte positions');
      }
      return readSelectedFrames(values.capture, fields.map(Number));
    }
    case 'pack': {
      const result = await buildPackage({
        archiveRoot: values.archive,
        receiptId: values.id,
        scopeFile: values.scope,
        outDir: values.out
      });
      if (values['handover-out']) {
        await writeFile(values['handover-out'], JSON.stringify(result.handover, null, 2) + '\n',
          { mode: 0o600 });
      }
      return {
        packageDir: result.packageDir,
        packageId: result.packageId,
        scopeDigest: result.scopeDigest,
        handover: result.handover,
        frameCount: result.manifest.frames.length,
        gapCount: result.manifest.gaps.length,
        verification: {
          verified: result.verification.verified,
          sessions: result.verification.sessions.map(session => ({
            sessionId: session.sessionId,
            supportLevel: session.supportLevel,
            archivedDisposition: session.archivedDisposition,
            packageDisposition: session.packageDisposition
          }))
        }
      };
    }
    case 'verify-package': {
      const verdict = await verifyPackage(values.package, {
        expectReceipt: values['expect-receipt'],
        expectScope: values['expect-scope'],
        expectPackage: values['expect-package']
      });
      if (values['receipt-out']) {
        await writeFile(values['receipt-out'], JSON.stringify(verdict, null, 2) + '\n', { mode: 0o600 });
      }
      if (!verdict.verified) process.exitCode = 1;
      return verdict;
    }
    case 'deliveries':
      return { deliveries: await listDeliveries(values.archive) };
  }
}

async function run(args) {
  const [command, ...rest] = args;
  if (!command || (command === '--help' && !rest.length)) {
    process.stdout.write(usage + '\n');
    return;
  }
  const result = await execute(command, options(command, rest));
  process.stdout.write(JSON.stringify(result, null, 2) + '\n');
}

try {
  await run(process.argv.slice(2));
} catch (error) {
  process.stderr.write(`projection: ${error.message}\n`);
  process.exitCode = 1;
}
