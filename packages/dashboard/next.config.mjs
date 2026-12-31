import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// The repository scanner loads tree-sitter parsers from .wasm asset files at
// runtime. On serverless (Vercel) Next's file tracing bundles the JS but not
// these assets, so the scan fails in the cloud. Force-include the .wasm files
// (and the built CLI/core) into the scan API functions. Globs cover both a
// hoisted root node_modules, a local one, and core's own node_modules (where
// npm currently installs them, since only @promptsonar/core depends on them).
const SCAN_ASSET_INCLUDES = [
  '../../node_modules/web-tree-sitter/*.wasm',
  '../../node_modules/tree-sitter-wasms/out/*.wasm',
  './node_modules/web-tree-sitter/*.wasm',
  './node_modules/tree-sitter-wasms/out/*.wasm',
  '../core/node_modules/web-tree-sitter/*.wasm',
  '../core/node_modules/tree-sitter-wasms/out/*.wasm',
];

/** @type {import('next').NextConfig} */
const nextConfig = {
  // Trace from the monorepo root so hoisted node_modules assets are found.
  outputFileTracingRoot: path.join(__dirname, '../../'),
  outputFileTracingIncludes: {
    '/api/repository': SCAN_ASSET_INCLUDES,
    '/api/repository/batch': SCAN_ASSET_INCLUDES,
    '/api/repository/fix': SCAN_ASSET_INCLUDES,
    '/api/playground': SCAN_ASSET_INCLUDES,
    '/api/skill-url': SCAN_ASSET_INCLUDES,
    '/x/[code]/opengraph-image': ['./assets/*.woff'],
  },
  // The repository scanner uses tree-sitter wasm parsers and filesystem glob
  // walking; these must load from node_modules at runtime, not be bundled.
  serverExternalPackages: [
    '@promptsonar/cli',
    '@promptsonar/core',
    'web-tree-sitter',
    'tree-sitter-wasms',
    'fast-glob',
    'ignore',
  ],
  async redirects() {
    const redirects = [
      // Pages without a working backend (mock login, billing, sample policies,
      // "coming soon" screens) are not served: there are no accounts, plans or
      // saved scans. Remove an entry when the page does something real.
      ...[
        '/login', '/overview', '/settings', '/settings/:path*', '/policies',
        '/projects', '/projects/:path*', '/history', '/risk-registry', '/intelligence',
        '/report-card',
      ].map((source) => ({ source, destination: '/', permanent: false })),
      // repository-v2 is the canonical repository surface (real scan engine +
      // scalable execution-flow graph + ported explorer UX). The earlier
      // /repository and /repository-explorer screens are retired and always
      // redirect here.
      {
        source: '/repository',
        destination: '/repository-v2',
        permanent: false,
      },
      {
        source: '/repository-explorer',
        destination: '/repository-v2',
        permanent: false,
      },
      // The legacy playground was removed; /playground-v4 replaces it.
      {
        source: '/playground',
        destination: '/playground-v4',
        permanent: false,
      },
    ];
    return redirects;
  },
};

export default nextConfig;
