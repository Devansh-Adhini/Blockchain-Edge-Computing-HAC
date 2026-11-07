// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/// @title Hierarchical Access Control Registry
/// @notice Stores public keys and versioned encrypted edge labels for an off-chain cryptographic hierarchy.
/// @dev All heavy cryptography happens off-chain. This contract stores bytes and emits events for agents.
contract HierarchicalAccessControl {

    /// @notice Public key published by an entity (address => pubkey bytes)
    mapping(address => bytes) public pubKeys;

    /// @notice EdgeLabel stores the encrypted tuples and metadata for an edge from -> to
    struct EdgeLabel {
        address from;        // publisher
        address to;          // recipient
        bytes enc_pk_to;     // Enc(pk_to, ek_from)  (ECIES-style bytes)
        bytes e_under;       // E(ek_to, ek_from)   (AES-GCM bytes)
        uint64 version;      // version number set by publisher
        uint256 timestamp;   // block timestamp when published
        bool deleted;        // soft-delete flag
    }

    // mapping: from => to => array of versioned EdgeLabel entries
    mapping(address => mapping(address => EdgeLabel[])) private edges;

    // The original registry storage above stays in place. Registered nodes use
    // this separate protocol namespace; legacy unregistered callers retain the ABI.
    uint256 public constant MAX_NODES = 128;
    mapping(address => bool) public nodeRegistered;
    mapping(address => uint32) public nodeLevel;
    mapping(address => uint64) public requiredKeyEpoch;
    mapping(address => uint64) public publishedKeyEpoch;
    mapping(address => uint64) public keyGeneration;
    uint64 public rekeyEpoch;
    uint256 public requestCount;

    struct RelationshipRequest {
        uint256 id;
        address authorizer;
        address resource;
        bool adding;
        bool resolved;
    }

    struct KeyOffer {
        bytes ciphertext;
        uint64 authorizerGeneration;
        uint64 resourceGeneration;
    }

    struct LabelGenerations {
        uint64 authorizerGeneration;
        uint64 resourceGeneration;
    }

    address[] private registeredNodes;
    mapping(address => uint256) private nodeIndex;
    mapping(address => mapping(address => bool)) private relationships;
    mapping(address => mapping(address => bool)) private relationshipSeen;
    mapping(address => address[]) private children;
    mapping(address => address[]) private parents;
    // Each active child's registration index occupies one bit. This bounds
    // subtree traversal even when the 128-node graph has many relationships.
    mapping(address => uint256) private childMasks;
    mapping(uint256 => RelationshipRequest) private requests;
    mapping(address => mapping(address => uint256)) public pendingRequest;
    mapping(address => mapping(address => KeyOffer)) private keyOffers;
    mapping(address => mapping(address => LabelGenerations)) private labelGenerations;

    /// @notice Emitted when an entity registers or updates its public key
    event KeyRegistered(address indexed who, bytes pubKey, uint256 timestamp);

    /// @notice Emitted when an edge label is published (EdgeAdd)
    event EdgePublished(
        address indexed from,
        address indexed to,
        bytes enc_pk_to,
        bytes e_under,
        uint64 version,
        uint256 timestamp
    );

    /// @notice Emitted when an edge label is soft-deleted
    event EdgeDeleted(address indexed from, address indexed to, uint64 version, uint256 timestamp);

    /// @notice Emitted when a key rotation is announced (publisher changes public key)
    event KeyRotated(address indexed who, bytes newPubKey, uint64 newVersion, uint256 timestamp);

    event NodeRegistered(address indexed who, uint32 level, bytes pubKey);
    event RelationshipChangeRequested(uint256 indexed id, address indexed authorizer, address indexed resource, bool adding);
    event RelationshipChanged(uint256 indexed id, address indexed authorizer, address indexed resource, bool adding);
    event RekeyRequired(address indexed who, uint64 epoch);
    event NodeKeyPublished(address indexed who, uint64 epoch, uint64 generation);
    event KeyOffered(address indexed authorizer, address indexed resource, bytes ciphertext, uint64 authorizerGeneration, uint64 resourceGeneration);

    // -------------------------
    // Key management functions
    // -------------------------

    /// @notice Register or update your public key bytes.
    /// @param pubKey The public key bytes (curve point encoding or other format)
    function registerPublicKey(bytes calldata pubKey) external {
        require(!nodeRegistered[msg.sender], "use-publishNodeKey");
        require(pubKey.length > 0, "pubKey-empty");
        pubKeys[msg.sender] = pubKey;
        emit KeyRegistered(msg.sender, pubKey, block.timestamp);
    }

    /// @notice Convenience getter to check whether a pubkey exists for an address.
    /// @param who address to query
    /// @return exists true if pubKey exists and non-empty
    function hasPubKey(address who) public view returns (bool exists) {
        return pubKeys[who].length > 0;
    }

    // -------------------------
    // Edge publish / delete
    // -------------------------

    /// @notice Publish an EdgeLabel (EdgeAdd). `msg.sender` is the publisher ("from").
    /// @param to Recipient address (the entity whose key is used in enc_pk_to)
    /// @param enc_pk_to Enc(pk_to, ek_from) - bytes from your off-chain crypto engine
    /// @param e_under   E(ek_to, ek_from) - bytes from your off-chain crypto engine
    /// @param version   Version number set by the publisher (increment as you rotate)
    function publishEdge(
        address to,
        bytes calldata enc_pk_to,
        bytes calldata e_under,
        uint64 version
    ) external {
        require(!nodeRegistered[msg.sender] && !nodeRegistered[to], "use-publishSynchronizedEdge");
        require(to != address(0), "to-zero");
        require(enc_pk_to.length > 0, "enc_pk_to-empty");
        require(e_under.length > 0, "e_under-empty");
        require(hasPubKey(to), "to-no-pubkey");       // recipient must have published a public key
        require(hasPubKey(msg.sender), "from-no-pubkey"); // publisher should have registered their pubkey (optional but recommended)

        EdgeLabel memory el = EdgeLabel({
            from: msg.sender,
            to: to,
            enc_pk_to: enc_pk_to,
            e_under: e_under,
            version: version,
            timestamp: block.timestamp,
            deleted: false
        });

        edges[msg.sender][to].push(el);

        emit EdgePublished(msg.sender, to, enc_pk_to, e_under, version, block.timestamp);
    }

    /// @notice Mark the latest label of (msg.sender -> to) as deleted (soft delete). Optionally specify version to delete.
    /// Only the original publisher may delete.
    /// @param to Recipient address
    /// @param version Version to mark deleted. If set to `type(uint64).max`, delete the latest version.
    function deleteEdge(address to, uint64 version) external {
        require(!nodeRegistered[msg.sender] && !nodeRegistered[to], "use-resolveRelationship");
        require(to != address(0), "to-zero");
        EdgeLabel[] storage arr = edges[msg.sender][to];
        require(arr.length > 0, "no-edge");

        uint256 idx;
        bool found = false;
        if (version == type(uint64).max) {
            idx = arr.length - 1;
            found = !arr[idx].deleted;
        } else {
            // search for the matching version from the end (most recent first)
            for (uint256 i = arr.length; i > 0; --i) {
                uint256 j = i - 1;
                if (arr[j].version == version) {
                    idx = j;
                    found = !arr[j].deleted;
                    break;
                }
            }
        }
        require(found, "version-not-found-or-already-deleted");

        arr[idx].deleted = true;
        emit EdgeDeleted(msg.sender, to, arr[idx].version, block.timestamp);
    }

    // -------------------------
    // Key rotation helper
    // -------------------------

    /// @notice Rotate your public key and emit KeyRotated event (for off-chain agents to respond).
    /// You should also republish new edge labels after rotating keys as required by your protocol.
    /// @param newPubKey The new public key bytes
    /// @param newVersion A monotonic version number representing this rotation
    function rotateKey(bytes calldata newPubKey, uint64 newVersion) external {
        require(!nodeRegistered[msg.sender], "use-publishNodeKey");
        require(newPubKey.length > 0, "newPubKey-empty");
        pubKeys[msg.sender] = newPubKey;
        emit KeyRotated(msg.sender, newPubKey, newVersion, block.timestamp);
    }

    // -------------------------
    // Read helpers
    // -------------------------

    /// @notice Get the number of versions stored for a given (from -> to) pair.
    function getEdgeCount(address from, address to) external view returns (uint256) {
        return edges[from][to].length;
    }

    /// @notice Get a specific EdgeLabel (by index) for a (from -> to) pair.
    /// @param from Publisher address
    /// @param to Recipient address
    /// @param index Index in the version array (0 = oldest)
    /// @return from_ Publisher address
    /// @return to_ Recipient address
    /// @return enc_pk_to Encrypted pk_to bytes
    /// @return e_under Encrypted ek bytes
    /// @return version Version of the edge
    /// @return timestamp Timestamp of creation
    /// @return deleted Soft-delete flag
    function getEdgeByIndex(address from, address to, uint256 index)
        external
        view
        returns (
            address from_,
            address to_,
            bytes memory enc_pk_to,
            bytes memory e_under,
            uint64 version,
            uint256 timestamp,
            bool deleted
        )
    {
        require(index < edges[from][to].length, "index-oob");
        EdgeLabel storage el = edges[from][to][index];
        return (el.from, el.to, el.enc_pk_to, el.e_under, el.version, el.timestamp, el.deleted);
    }

    /// @notice Get the latest (most recent) EdgeLabel for a (from -> to) pair.
    /// @param from Publisher address
    /// @param to Recipient address
    /// @return from_ Publisher address
    /// @return to_ Recipient address
    /// @return enc_pk_to Encrypted pk_to bytes
    /// @return e_under Encrypted ek bytes
    /// @return version Version of the edge
    /// @return timestamp Timestamp of creation
    /// @return deleted Soft-delete flag
    function getLatestEdge(address from, address to)
        external
        view
        returns (
            address from_,
            address to_,
            bytes memory enc_pk_to,
            bytes memory e_under,
            uint64 version,
            uint256 timestamp,
            bool deleted
        )
    {
        uint256 len = edges[from][to].length;
        require(len > 0, "no-edge");
        EdgeLabel storage el = edges[from][to][len - 1];
        return (el.from, el.to, el.enc_pk_to, el.e_under, el.version, el.timestamp, el.deleted);
    }

    /// @notice Convenience: read the public key for an address.
    function getPubKey(address who) external view returns (bytes memory) {
        return pubKeys[who];
    }

    /// @notice Register an independent node. Levels remain immutable to keep
    /// every active authorizer-to-resource relationship acyclic.
    function registerNode(bytes calldata pubKey, uint32 level) external {
        require(pubKey.length > 0, "pubKey-empty");
        if (nodeRegistered[msg.sender]) {
            require(nodeLevel[msg.sender] == level, "level-immutable");
            require(keccak256(pubKeys[msg.sender]) == keccak256(pubKey), "registered-key-mismatch");
            return;
        }
        require(registeredNodes.length < MAX_NODES, "node-limit");
        nodeRegistered[msg.sender] = true;
        nodeLevel[msg.sender] = level;
        keyGeneration[msg.sender] = 1;
        nodeIndex[msg.sender] = registeredNodes.length;
        registeredNodes.push(msg.sender);
        pubKeys[msg.sender] = pubKey;
        emit KeyRegistered(msg.sender, pubKey, block.timestamp);
        emit NodeRegistered(msg.sender, level, pubKey);
    }

    /// @notice A resource requests a grant; either endpoint can request removal.
    function requestRelationship(address authorizer, address resource, bool adding) external returns (uint256 id) {
        require(nodeRegistered[authorizer] && nodeRegistered[resource], "node-not-registered");
        require(authorizer != resource, "self-edge");
        require(nodeLevel[authorizer] < nodeLevel[resource], "invalid-level");
        if (adding) require(msg.sender == resource, "resource-only");
        else require(msg.sender == authorizer || msg.sender == resource, "endpoint-only");
        require(relationships[authorizer][resource] != adding, "relationship-state");
        require(pendingRequest[authorizer][resource] == 0, "request-pending");
        id = ++requestCount;
        requests[id] = RelationshipRequest(id, authorizer, resource, adding, false);
        pendingRequest[authorizer][resource] = id;
        emit RelationshipChangeRequested(id, authorizer, resource, adding);
    }

    /// @notice Resolve a request and invalidate keys throughout the resource's
    /// currently reachable subtree. Each node must publish its own new key.
    function resolveRelationship(uint256 id) external {
        RelationshipRequest storage request = requests[id];
        require(request.id != 0, "request-not-found");
        require(!request.resolved, "request-resolved");
        if (request.adding) require(msg.sender == request.authorizer, "authorizer-only");
        else require(msg.sender == request.authorizer || msg.sender == request.resource, "endpoint-only");
        require(pendingRequest[request.authorizer][request.resource] == id, "request-not-current");
        require(relationships[request.authorizer][request.resource] != request.adding, "relationship-state");

        relationships[request.authorizer][request.resource] = request.adding;
        uint256 resourceBit = uint256(1) << nodeIndex[request.resource];
        if (request.adding) {
            childMasks[request.authorizer] |= resourceBit;
            if (!relationshipSeen[request.authorizer][request.resource]) {
                relationshipSeen[request.authorizer][request.resource] = true;
                children[request.authorizer].push(request.resource);
                parents[request.resource].push(request.authorizer);
            }
        } else {
            childMasks[request.authorizer] &= ~resourceBit;
            EdgeLabel[] storage history = edges[request.authorizer][request.resource];
            if (history.length > 0 && !history[history.length - 1].deleted) {
                history[history.length - 1].deleted = true;
                emit EdgeDeleted(request.authorizer, request.resource, history[history.length - 1].version, block.timestamp);
            }
        }
        request.resolved = true;
        delete pendingRequest[request.authorizer][request.resource];
        emit RelationshipChanged(id, request.authorizer, request.resource, request.adding);
        _invalidateSubtree(request.resource, ++rekeyEpoch);
    }

    function getRequest(uint256 id) external view returns (RelationshipRequest memory) {
        require(requests[id].id != 0, "request-not-found");
        return requests[id];
    }

    function getRelationship(address authorizer, address resource) external view returns (bool) {
        return relationships[authorizer][resource];
    }

    function getChildren(address authorizer) external view returns (address[] memory) {
        address[] storage candidates = children[authorizer];
        uint256 count;
        for (uint256 i = 0; i < candidates.length; ++i) if (relationships[authorizer][candidates[i]]) ++count;
        address[] memory active = new address[](count);
        uint256 position;
        for (uint256 i = 0; i < candidates.length; ++i) if (relationships[authorizer][candidates[i]]) active[position++] = candidates[i];
        return active;
    }

    function getParents(address resource) external view returns (address[] memory) {
        address[] storage candidates = parents[resource];
        uint256 count;
        for (uint256 i = 0; i < candidates.length; ++i) if (relationships[candidates[i]][resource]) ++count;
        address[] memory active = new address[](count);
        uint256 position;
        for (uint256 i = 0; i < candidates.length; ++i) if (relationships[candidates[i]][resource]) active[position++] = candidates[i];
        return active;
    }

    function publishNodeKey(bytes calldata newPubKey, uint64 epoch) external {
        require(nodeRegistered[msg.sender], "node-not-registered");
        require(epoch == requiredKeyEpoch[msg.sender] && epoch > publishedKeyEpoch[msg.sender], "key-epoch-not-current");
        require(newPubKey.length > 0, "pubKey-empty");
        require(keccak256(pubKeys[msg.sender]) != keccak256(newPubKey), "public-key-unchanged");
        pubKeys[msg.sender] = newPubKey;
        publishedKeyEpoch[msg.sender] = epoch;
        uint64 generation = ++keyGeneration[msg.sender];
        emit KeyRotated(msg.sender, newPubKey, generation, block.timestamp);
        emit NodeKeyPublished(msg.sender, epoch, generation);
    }

    function submitKeyOffer(address authorizer, bytes calldata ciphertext, uint64 authorizerGeneration, uint64 resourceGeneration) external {
        _requireCurrentKeys(authorizer, msg.sender, authorizerGeneration, resourceGeneration);
        require(ciphertext.length == 125, "offer-length");
        keyOffers[authorizer][msg.sender] = KeyOffer(ciphertext, authorizerGeneration, resourceGeneration);
        emit KeyOffered(authorizer, msg.sender, ciphertext, authorizerGeneration, resourceGeneration);
    }

    function getKeyOffer(address authorizer, address resource) external view returns (KeyOffer memory) {
        return keyOffers[authorizer][resource];
    }

    function publishSynchronizedEdge(address resource, bytes calldata enc_pk_to, bytes calldata e_under, uint64 authorizerGeneration, uint64 resourceGeneration) external {
        _requireCurrentKeys(msg.sender, resource, authorizerGeneration, resourceGeneration);
        require(enc_pk_to.length == 125, "offer-length");
        require(e_under.length == 60, "label-length");
        KeyOffer storage offer = keyOffers[msg.sender][resource];
        require(offer.authorizerGeneration == authorizerGeneration && offer.resourceGeneration == resourceGeneration, "offer-generation-stale");
        require(keccak256(offer.ciphertext) == keccak256(enc_pk_to), "offer-mismatch");
        EdgeLabel[] storage history = edges[msg.sender][resource];
        uint64 version = history.length == 0 ? 1 : history[history.length - 1].version + 1;
        history.push(EdgeLabel(msg.sender, resource, enc_pk_to, e_under, version, block.timestamp, false));
        labelGenerations[msg.sender][resource] = LabelGenerations(authorizerGeneration, resourceGeneration);
        emit EdgePublished(msg.sender, resource, enc_pk_to, e_under, version, block.timestamp);
    }

    function isSynchronizedEdge(address authorizer, address resource) external view returns (bool) {
        if (!relationships[authorizer][resource]
            || requiredKeyEpoch[authorizer] != publishedKeyEpoch[authorizer]
            || requiredKeyEpoch[resource] != publishedKeyEpoch[resource]) return false;
        EdgeLabel[] storage history = edges[authorizer][resource];
        if (history.length == 0 || history[history.length - 1].deleted) return false;
        LabelGenerations storage generations = labelGenerations[authorizer][resource];
        return generations.authorizerGeneration == keyGeneration[authorizer]
            && generations.resourceGeneration == keyGeneration[resource];
    }

    function _requireCurrentKeys(address authorizer, address resource, uint64 authorizerGeneration, uint64 resourceGeneration) private view {
        require(nodeRegistered[authorizer] && nodeRegistered[resource], "node-not-registered");
        require(relationships[authorizer][resource], "relationship-inactive");
        require(requiredKeyEpoch[authorizer] == publishedKeyEpoch[authorizer]
            && requiredKeyEpoch[resource] == publishedKeyEpoch[resource], "keys-not-ready");
        require(keyGeneration[authorizer] == authorizerGeneration
            && keyGeneration[resource] == resourceGeneration, "key-generation-stale");
    }

    function _invalidateSubtree(address resource, uint64 epoch) private {
        address[] memory queue = new address[](registeredNodes.length);
        queue[0] = resource;
        uint256 visited = uint256(1) << nodeIndex[resource];
        uint256 head;
        uint256 tail = 1;
        while (head < tail) {
            address current = queue[head++];
            requiredKeyEpoch[current] = epoch;
            emit RekeyRequired(current, epoch);
            uint256 unseen = childMasks[current] & ~visited;
            while (unseen != 0) {
                uint256 bit = unseen & (~unseen + 1);
                visited |= bit;
                unseen &= unseen - 1;
                queue[tail++] = registeredNodes[_bitIndex(bit)];
            }
        }
    }

    function _bitIndex(uint256 bit) private pure returns (uint256 index) {
        if (bit >> 64 != 0) { index += 64; bit >>= 64; }
        if (bit >> 32 != 0) { index += 32; bit >>= 32; }
        if (bit >> 16 != 0) { index += 16; bit >>= 16; }
        if (bit >> 8 != 0) { index += 8; bit >>= 8; }
        if (bit >> 4 != 0) { index += 4; bit >>= 4; }
        if (bit >> 2 != 0) { index += 2; bit >>= 2; }
        if (bit >> 1 != 0) ++index;
    }
}
