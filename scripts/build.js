import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const rootDir = path.resolve(__dirname, '..');
const outDir = path.join(rootDir, 'dist');

const REQUIRED_ENTRIES = ['index.html', 'css', 'js', 'fonts', 'art'];
const COPY_ENTRIES = ['index.html', 'css', 'js', 'fonts', 'art', 'public'];

for (const entry of REQUIRED_ENTRIES) {
  const fullPath = path.join(rootDir, entry);
  if (!fs.existsSync(fullPath)) {
    console.error(`Build failed: missing required entry "${entry}"`);
    process.exit(1);
  }
}

fs.rmSync(outDir, { recursive: true, force: true });
fs.mkdirSync(outDir, { recursive: true });

for (const entry of COPY_ENTRIES) {
  const src = path.join(rootDir, entry);
  if (!fs.existsSync(src)) continue;
  const dest = path.join(outDir, entry);
  fs.cpSync(src, dest, { recursive: true });
}

console.log('Built static site into dist/');
