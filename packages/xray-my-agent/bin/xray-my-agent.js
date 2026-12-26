#!/usr/bin/env node
// `npx xray-my-agent` is `promptsonar xray` under a name people can remember.
process.argv.splice(2, 0, 'xray');
require('@promptsonar/cli/dist/cli.js');
