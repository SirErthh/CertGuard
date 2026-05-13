import hashlib


def hash_leaf(field, value):
    """Canonical leaf hash: SHA-256 of 'field:value'."""
    return hashlib.sha256(f"{field}:{value}".encode()).hexdigest()


def _pad_to_power_of_2(leaves):
    """Pad leaf list to the next power of 2 by repeating the last leaf."""
    n = len(leaves)
    if n == 0:
        return []
    size = 1
    while size < n:
        size <<= 1
    return leaves + [leaves[-1]] * (size - n)


def build_tree(leaf_hashes):
    """
    Build a Merkle tree from a list of leaf hash hex strings.
    Returns (levels, root_hash).
    levels[0] = padded leaves, levels[-1] = [root].
    """
    if not leaf_hashes:
        return [], ""

    padded = _pad_to_power_of_2(leaf_hashes)
    levels = [padded]
    current = padded[:]

    while len(current) > 1:
        next_level = []
        for i in range(0, len(current), 2):
            combined = current[i] + current[i + 1]
            next_level.append(hashlib.sha256(combined.encode()).hexdigest())
        levels.append(next_level)
        current = next_level

    return levels, levels[-1][0]


def get_proof(levels, leaf_index):
    """
    Return the Merkle proof (sibling path) for the leaf at leaf_index.
    Each step is {"hash": <sibling_hash>, "position": "left"|"right"}.
    "right" means our node is on the left (sibling appended to the right).
    """
    proof = []
    idx = leaf_index
    for level in levels[:-1]:       # every level except the root
        if idx % 2 == 0:
            sibling_idx = min(idx + 1, len(level) - 1)
            proof.append({"hash": level[sibling_idx], "position": "right"})
        else:
            proof.append({"hash": level[idx - 1], "position": "left"})
        idx //= 2
    return proof


def verify_proof(leaf_hash, proof, root):
    """
    Verify a Merkle inclusion proof.
    Returns True if leaf_hash is provably in the tree whose root is root.
    """
    current = leaf_hash
    for step in proof:
        if step["position"] == "right":
            combined = current + step["hash"]
        else:
            combined = step["hash"] + current
        current = hashlib.sha256(combined.encode()).hexdigest()
    return current == root
