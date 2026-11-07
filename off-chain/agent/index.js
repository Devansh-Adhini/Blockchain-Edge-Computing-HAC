#!/usr/bin/env node
const { run } = require("./runtime");

if (require.main === module) {
  run(process.argv.slice(2)).catch(error => {
    console.error(`HAC: ${error.reason || error.message || "Operation failed"}`);
    process.exitCode = 1;
  });
}

module.exports = { run };
