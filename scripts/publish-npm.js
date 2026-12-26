#!/usr/bin/env node
// Publishes the npm packages in dependency order. Safe to run again: versions
// that are already on npm are skipped, so an interrupted release can continue.
// Usage: npm run publish:npm   (from the repository root, after npm ci)
const { spawnSync } = require('child_process');
const path = require('path');
const root = path.resolve(__dirname, '..');
const npm = (args, options = {}) => spawnSync('npm', args, { cwd: root, encoding: 'utf-8', shell: process.platform === 'win32', ...options });
const stop = message => { console.error(`\n✗ ${message}`); process.exit(1); };

const user = npm(['whoami']);
if (user.status !== 0) stop('You are not logged in to npm. Run: npm login\n  Then run this again.');
console.log(`Logged in to npm as ${user.stdout.trim()}.`);
if (spawnSync('git', ['status', '--porcelain', '--untracked-files=no', '--', 'packages'], { cwd: root, encoding: 'utf-8' }).stdout.trim()) stop('There are uncommitted changes in packages/. Commit or discard them first.');

for (const dir of ['core', 'cli', 'xray-my-agent']) {
  const { name, version } = require(path.join(root, 'packages', dir, 'package.json'));
  if (npm(['view', `${name}@${version}`, 'version']).stdout.trim() === version) {
    console.log(`✓ ${name}@${version} is already on npm.`);
    continue;
  }
  console.log(`\nPublishing ${name}@${version} (approve it in the browser if asked)…`);
  if (npm(['publish', '--workspace', `packages/${dir}`], { stdio: 'inherit' }).status !== 0) stop(`${name} was not published. Fix the error above and run this again; finished packages are skipped.`);
}
const { version } = require(path.join(root, 'package.json'));
console.log(`\n✓ All packages are on npm at ${version}.\nNext: git tag v${version} && git push origin v${version}`);
