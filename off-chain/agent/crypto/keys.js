const { execFileSync } = require("child_process");
const path = require("path");

const wrapperPath = path.join(__dirname, "..", "crypto_engine_wrapper.py");

/** Exchange JSON with the local Python engine without shell interpolation. */
function callCrypto(command, payload) {
    const python = process.env.PYTHON_BIN || (process.platform === "win32" ? "python" : "python3");
    try {
        const output = execFileSync(python, [wrapperPath, command], {
            input: JSON.stringify(payload),
            encoding: "utf8",
            windowsHide: true,
            stdio: ["pipe", "pipe", "pipe"],
            maxBuffer: 1024 * 1024,
            timeout: 30000,
        });
        return JSON.parse(output);
    } catch (_) {
        // Child-process errors can embed stdout/stderr, including secret keys.
        throw new Error("Local crypto operation failed; check Python dependencies, node configuration, and encrypted inputs.");
    }
}

/** Load or exclusively create this node's own existing-format identity. */
function keygen(entityId, skiHex = null, options = {}) {
    return callCrypto("keygen", { entityId, skiHex, keystoreDir: options.keystoreDir });
}

function exportPubHex(pubHex) {
    return pubHex;
}

module.exports = { keygen, exportPubHex, callCrypto };
