const { callCrypto } = require("./keys");

/** Historical low-level payload API; generalized nodes use offer/label. */
function makeEdgePayload(fromId, toPubHex, ekFromHex, ekToHex) {
    return callCrypto("make_payload", { fromId, toPubHex, ekFromHex, ekToHex });
}

function decodeEdgePayload(recipientPrivHex, payload) {
    return callCrypto("decode_payload", { recipientPrivHex, payload });
}

module.exports = { makeEdgePayload, decodeEdgePayload };
