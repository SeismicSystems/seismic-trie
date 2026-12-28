//! Proof verification logic.

use crate::{
    EMPTY_ROOT_HASH,
    nodes::{BranchNode, CHILD_INDEX_RANGE, RlpNode, TrieNode},
    proof::ProofVerificationError,
};
use alloc::vec::Vec;
use alloy_primitives::{B256, Bytes};
use alloy_rlp::{Decodable, EMPTY_STRING_CODE};
use core::ops::Deref;
use nybbles::Nibbles;

/// Maximum allowed size (in bytes) of a single proof node.
///
/// A fully populated branch node has 17 children x 33 bytes each, approximately 561 bytes of
/// payload, plus RLP overhead. We use 1024 bytes as a safe upper bound.
pub const MAX_PROOF_NODE_SIZE: usize = 1024;

/// Maximum allowed number of proof nodes.
///
/// A valid Merkle-Patricia proof path is bounded by the key length. For Keccak256 keys,
/// that is 64 nibbles, so at most 65 nodes (including the root).
pub const MAX_PROOF_NODES: usize = 65;

/// Verify the proof for given key value pair against the provided state root.
///
/// The expected node value can be either [Some] if it's expected to be present
/// in the tree or [None] if this is an exclusion proof.
pub fn verify_proof<'a, I>(
    root: B256,
    key: Nibbles,
    expected_value: Option<Vec<u8>>,
    expected_is_private: bool,
    proof: I,
) -> Result<(), ProofVerificationError>
where
    I: IntoIterator<Item = &'a Bytes>,
{
    let proof: Vec<&'a Bytes> = proof.into_iter().collect();

    // Enforce maximum proof node count.
    if proof.len() > MAX_PROOF_NODES {
        return Err(ProofVerificationError::TooManyProofNodes {
            got: proof.len(),
            max: MAX_PROOF_NODES,
        });
    }

    let mut proof = proof.into_iter().peekable();

    // If the proof is empty or contains only an empty node, the expected value must be None.
    if proof.peek().is_none_or(|node| node.as_ref() == [EMPTY_STRING_CODE]) {
        // Consume the first element (if any), then ensure no trailing nodes remain.
        proof.next();
        if proof.next().is_some() {
            return Err(ProofVerificationError::TrailingProofNodes);
        }
        return if root == EMPTY_ROOT_HASH {
            if expected_value.is_none() {
                Ok(())
            } else {
                Err(ProofVerificationError::ValueMismatch {
                    path: key,
                    got: None,
                    expected: expected_value.map(Bytes::from),
                    got_private: false,
                    expected_private: expected_is_private,
                })
            }
        } else {
            Err(ProofVerificationError::RootMismatch { got: EMPTY_ROOT_HASH, expected: root })
        };
    }

    let mut walked_path = Nibbles::new();
    let mut last_decoded_node = Some(NodeDecodingResult::Node(RlpNode::word_rlp(&root)));
    let mut last_decoded_node_is_private = false;
    for node in proof {
        // Enforce maximum proof node size.
        if node.len() > MAX_PROOF_NODE_SIZE {
            return Err(ProofVerificationError::ProofNodeTooLarge {
                got: node.len(),
                max: MAX_PROOF_NODE_SIZE,
            });
        }
        // Check if the node that we just decoded (or root node, if we just started) matches
        // the expected node from the proof.
        if !matches!(&last_decoded_node, Some(NodeDecodingResult::Node(expected)) if RlpNode::from_rlp(node).as_slice() == expected.as_slice())
        {
            let got = Some(Bytes::copy_from_slice(node));
            let expected = last_decoded_node.as_deref().map(Bytes::copy_from_slice);
            return Err(ProofVerificationError::ValueMismatch {
                path: walked_path,
                got,
                expected,
                got_private: last_decoded_node_is_private,
                expected_private: false,
            });
        }

        // Decode the next node from the proof.
        last_decoded_node = process_trie_node(
            TrieNode::decode(&mut &node[..])?,
            &mut walked_path,
            &key,
            &mut last_decoded_node_is_private,
        )?;
    }

    // A pending child on the requested path means the proof ended early.
    // Divergence at an extension, however, is a valid exclusion.
    if key.starts_with(&walked_path)
        && matches!(last_decoded_node, Some(NodeDecodingResult::Node(_)))
    {
        return Err(ProofVerificationError::ValueMismatch {
            path: key,
            got: last_decoded_node.as_deref().map(Bytes::copy_from_slice),
            expected: expected_value.map(Bytes::from),
            got_private: last_decoded_node_is_private,
            expected_private: expected_is_private,
        });
    }

    last_decoded_node = last_decoded_node.filter(|_| walked_path == key);
    // For exclusion proofs (expected_value is None), we don't check the privacy flag
    // because the privacy of an adjacent leaf where the proof terminates is irrelevant.
    if last_decoded_node.as_deref() == expected_value.as_deref()
        && (expected_value.is_none() || last_decoded_node_is_private == expected_is_private)
    {
        Ok(())
    } else {
        Err(ProofVerificationError::ValueMismatch {
            path: key,
            got: last_decoded_node.as_deref().map(Bytes::copy_from_slice),
            expected: expected_value.map(Bytes::from),
            got_private: last_decoded_node_is_private,
            expected_private: expected_is_private,
        })
    }
}

/// The result of decoding a node from the proof.
///
/// - [`TrieNode::Branch`] is decoded into a [`NodeDecodingResult::Value`] if the node at the
///   specified nibble was decoded into an in-place encoded [`TrieNode::Leaf`], or into a
///   [`NodeDecodingResult::Node`] otherwise.
/// - [`TrieNode::Extension`] is always decoded into a [`NodeDecodingResult::Node`].
/// - [`TrieNode::Leaf`] is always decoded into a [`NodeDecodingResult::Value`].
#[derive(Debug, PartialEq, Eq)]
enum NodeDecodingResult {
    Node(RlpNode),
    Value(Vec<u8>),
}

impl Deref for NodeDecodingResult {
    type Target = [u8];

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Node(node) => node.as_slice(),
            Self::Value(value) => value,
        }
    }
}

/// Appends `path` to the walked path. Rejects a cumulative path longer than a 256-bit key, since
/// [`Nibbles::extend`] panics beyond that length.
#[inline]
fn extend_walked_path(
    walked_path: &mut Nibbles,
    path: &Nibbles,
) -> Result<(), ProofVerificationError> {
    if walked_path.len() + path.len() > B256::len_bytes() * 2 {
        return Err(alloy_rlp::Error::Custom("proof path exceeds 64 nibbles").into());
    }
    walked_path.extend(path);
    Ok(())
}

#[inline]
fn process_trie_node(
    node: TrieNode,
    walked_path: &mut Nibbles,
    key: &Nibbles,
    last_decoded_node_is_private: &mut bool,
) -> Result<Option<NodeDecodingResult>, ProofVerificationError> {
    let node = match node {
        TrieNode::Branch(branch) => {
            process_branch(branch, walked_path, key, last_decoded_node_is_private)?
        }
        TrieNode::Extension(extension) => {
            extend_walked_path(walked_path, &extension.key)?;
            if extension.child.is_hash() {
                Some(NodeDecodingResult::Node(extension.child))
            } else {
                process_trie_node(
                    TrieNode::decode(&mut &extension.child[..])?,
                    walked_path,
                    key,
                    last_decoded_node_is_private,
                )?
            }
        }
        TrieNode::Leaf(leaf) => {
            extend_walked_path(walked_path, &leaf.key)?;
            *last_decoded_node_is_private = leaf.is_private;
            Some(NodeDecodingResult::Value(leaf.value))
        }
        TrieNode::EmptyRoot => return Err(ProofVerificationError::UnexpectedEmptyRoot),
    };
    Ok(node)
}

#[inline]
fn process_branch(
    mut branch: BranchNode,
    walked_path: &mut Nibbles,
    key: &Nibbles,
    last_decoded_node_is_private: &mut bool,
) -> Result<Option<NodeDecodingResult>, ProofVerificationError> {
    if let Some(next) = key.get(walked_path.len()) {
        let mut stack_ptr = branch.as_ref().first_child_index();
        for index in CHILD_INDEX_RANGE {
            if branch.state_mask.is_bit_set(index) {
                if index == next {
                    walked_path.push(next);

                    let child = branch.stack.remove(stack_ptr);
                    if child.len() == B256::len_bytes() + 1 {
                        return Ok(Some(NodeDecodingResult::Node(child)));
                    } else {
                        // This node is encoded in-place.
                        match TrieNode::decode(&mut &child[..])? {
                            TrieNode::Branch(child_branch) => {
                                // An in-place branch node can only have direct, also in-place
                                // encoded, leaf children, as anything else overflows this branch
                                // node, making it impossible to be encoded in-place in the first
                                // place.
                                return process_branch(
                                    child_branch,
                                    walked_path,
                                    key,
                                    last_decoded_node_is_private,
                                );
                            }
                            TrieNode::Extension(child_extension) => {
                                extend_walked_path(walked_path, &child_extension.key)?;

                                // If the extension node's child is a hash, the encoded extension
                                // node itself wouldn't fit for encoding in-place. So this extension
                                // node must have a child that is also encoded in-place.
                                //
                                // Since the child cannot be a leaf node (otherwise this node itself
                                // would be a leaf node, not an extension node), the child must be a
                                // branch node encoded in-place.
                                match TrieNode::decode(&mut &child_extension.child[..])? {
                                    TrieNode::Branch(extension_child_branch) => {
                                        return process_branch(
                                            extension_child_branch,
                                            walked_path,
                                            key,
                                            last_decoded_node_is_private,
                                        );
                                    }
                                    node @ (TrieNode::EmptyRoot
                                    | TrieNode::Extension(_)
                                    | TrieNode::Leaf(_)) => {
                                        return Err(ProofVerificationError::UnexpectedNodeChild(
                                            alloc::format!("{node:?}"),
                                        ));
                                    }
                                }
                            }
                            TrieNode::Leaf(child_leaf) => {
                                extend_walked_path(walked_path, &child_leaf.key)?;
                                *last_decoded_node_is_private = child_leaf.is_private;
                                return Ok(Some(NodeDecodingResult::Value(child_leaf.value)));
                            }
                            TrieNode::EmptyRoot => {
                                return Err(ProofVerificationError::UnexpectedEmptyRoot);
                            }
                        }
                    };
                }
                stack_ptr += 1;
            }
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        HashBuilder, TrieMask,
        nodes::{BranchNode, ExtensionNode, LeafNode},
        proof::{ProofNodes, ProofRetainer},
        triehash_trie_root,
    };
    use alloy_primitives::hex;
    use alloy_rlp::{EMPTY_STRING_CODE, Encodable};
    use core::str::FromStr;

    #[test]
    fn cumulative_path_over_64_nibbles_rejected() {
        // A hash-linked extension of 30 nibbles followed by a leaf. A leaf of 34 nibbles makes the
        // walked path exactly the 64 nibbles of the key, while 35 nibbles overflows `Nibbles`.
        // The value is 32 bytes so the leaf is referenced by hash rather than encoded in-place.
        let key = Nibbles::from_nibbles([0x1; 64]);
        let value = vec![0x64; 32];
        let verify = |leaf_len: usize| {
            let leaf = TrieNode::Leaf(LeafNode::new(
                Nibbles::from_nibbles(vec![0x1; leaf_len]),
                value.clone(),
                false,
            ));
            let leaf = Bytes::from(alloy_rlp::encode(leaf));
            let child = RlpNode::word_rlp(&alloy_primitives::keccak256(&leaf));
            let extension =
                TrieNode::Extension(ExtensionNode::new(Nibbles::from_nibbles([0x1; 30]), child));
            let extension = Bytes::from(alloy_rlp::encode(extension));
            let root = alloy_primitives::keccak256(&extension);
            verify_proof(root, key, Some(value.clone()), false, [&extension, &leaf])
        };

        assert_eq!(verify(34), Ok(()));
        assert_eq!(
            verify(35),
            Err(ProofVerificationError::Rlp(alloy_rlp::Error::Custom(
                "proof path exceeds 64 nibbles"
            )))
        );
    }

    #[test]
    fn truncated_proof_rejected() {
        let target = Nibbles::unpack(B256::with_last_byte(0x42));
        let retainer = ProofRetainer::from_iter([target]);
        let mut builder = HashBuilder::default().with_proof_retainer(retainer);
        for key in 0..=0xff {
            let hash = B256::with_last_byte(key);
            builder.add_leaf(Nibbles::unpack(hash), &hash[..], true);
        }
        let root = builder.root();
        let proof = builder.take_proof_nodes().into_nodes_sorted();
        let nodes = proof.iter().map(|(_, node)| node);
        let value = B256::with_last_byte(0x42).to_vec();
        assert_eq!(verify_proof(root, target, Some(value), true, nodes.clone()), Ok(()));
        for len in 1..proof.len() {
            assert!(verify_proof(root, target, None, false, nodes.clone().take(len)).is_err());
        }
    }

    #[test]
    fn empty_trie() {
        let empty_is_private = false;
        let key = Nibbles::unpack(B256::repeat_byte(42));
        let mut hash_builder =
            HashBuilder::default().with_proof_retainer(<ProofRetainer>::default());
        let root = hash_builder.root();
        let proof = hash_builder.take_proof_nodes();
        assert_eq!(
            proof,
            ProofNodes::from_iter([(Nibbles::default(), Bytes::from([EMPTY_STRING_CODE]))])
        );
        assert_eq!(
            verify_proof(
                root,
                key,
                None,
                empty_is_private,
                proof.into_nodes_sorted().iter().map(|(_, node)| node),
            ),
            Ok(())
        );

        let mut dummy_proof = vec![];
        BranchNode::default().encode(&mut dummy_proof);
        assert_eq!(
            verify_proof(root, key, None, empty_is_private, [&Bytes::from(dummy_proof.clone())]),
            Err(ProofVerificationError::ValueMismatch {
                path: Nibbles::default(),
                got: Some(Bytes::from(dummy_proof)),
                expected: Some(Bytes::from(RlpNode::word_rlp(&EMPTY_ROOT_HASH)[..].to_vec())),
                got_private: false,
                expected_private: empty_is_private,
            })
        );
    }

    #[test]
    fn inlined_trie_leaves() {
        // root: ext(a7)
        // a7: branch(children: 1, 7, f)
        // a77: ext(d3)
        // a77d3: branch(children: 3 (key: 70, value: 0x31), 9 (key: 70, value: 0x312e32))
        let root =
            B256::from_str("8523a13fdb0aa86480a61e34443a951e85e618b5c9b23b9e74cf2754941ce061")
                .unwrap();
        let proof = [
            Bytes::from_str("e48200a7a080389e2b58154f1b8756223ec9ac277b6a166417b4279f016cb86582afb5ae6c").unwrap(),
            Bytes::from_str("f84080c7833135508234358080808080a0d03438e4f6601da47dab30f52e4325509012ebc1a1c8901fd10d37e05db48bf180808080808080c88339365083312e3180").unwrap(),
            Bytes::from_str("e08200d3dc808080c4822070318080808080c782207083312e3280808080808080").unwrap()
        ];

        let first_key = Nibbles::unpack(hex!("a77d3370"));
        let first_value = vec![0x31];
        let second_key = Nibbles::unpack(hex!("a77d3970"));
        let second_value = hex!("0x312e32").to_vec();

        assert_eq!(verify_proof(root, first_key, Some(first_value.clone()), false, &proof), Ok(()));
        assert_eq!(
            verify_proof(root, first_key, None, false, &proof),
            Err(ProofVerificationError::ValueMismatch {
                path: first_key,
                got: Some(first_value.into()),
                expected: None,
                got_private: false,
                expected_private: false,
            })
        );

        assert_eq!(
            verify_proof(root, second_key, Some(second_value.clone()), false, &proof),
            Ok(())
        );
        assert_eq!(
            verify_proof(root, second_key, None, false, &proof),
            Err(ProofVerificationError::ValueMismatch {
                path: second_key,
                got: Some(second_value.into()),
                expected: None,
                got_private: false,
                expected_private: false,
            })
        );
    }

    #[test]
    fn single_leaf_trie_proof_verification() {
        let is_private = false; // basic test with no private leaf
        let target = Nibbles::unpack(B256::with_last_byte(0x2));
        let target_value = B256::with_last_byte(0x2);
        let non_existent_target = Nibbles::unpack(B256::with_last_byte(0x3));

        let retainer = ProofRetainer::from_iter([target, non_existent_target]);
        let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);
        hash_builder.add_leaf(target, &target_value[..], is_private);
        let root = hash_builder.root();
        assert_eq!(root, triehash_trie_root([(target.pack(), target.pack())]));

        let proof = hash_builder.take_proof_nodes().into_nodes_sorted();
        println!("{:?}", proof);
        assert_eq!(
            verify_proof(
                root,
                target,
                Some(target_value.to_vec()),
                is_private,
                proof.iter().map(|(_, node)| node)
            ),
            Ok(())
        );
    }

    #[test]
    fn private_leaf_trie_proof_verification() {
        // Create two leaves with different keys and values
        let first_key = Nibbles::unpack(B256::with_last_byte(0x1));
        let first_value = B256::with_last_byte(0x1);
        let second_key = Nibbles::unpack(B256::with_last_byte(0x2));
        let second_value = B256::with_last_byte(0x2);

        // Create a retainer for both keys
        let retainer = ProofRetainer::from_iter([first_key.clone(), second_key.clone()]);
        let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);

        // Add both leaves
        hash_builder.add_leaf(first_key.clone(), &first_value[..], false);
        hash_builder.add_leaf(second_key.clone(), &second_value[..], true);

        let root = hash_builder.root();
        let proof = hash_builder.take_proof_nodes();

        // Get proof nodes for first leaf
        let first_proof = proof.matching_nodes_sorted(&first_key);
        // Verify first leaf exists
        assert_eq!(
            verify_proof(
                root,
                first_key.clone(),
                Some(first_value.to_vec()),
                false,
                first_proof.iter().map(|(_, node)| node)
            ),
            Ok(())
        );
        // Verify private version does not exist
        assert!(
            verify_proof(
                root,
                first_key.clone(),
                Some(first_value.to_vec()),
                true,
                first_proof.iter().map(|(_, node)| node)
            )
            .is_err()
        );

        // Get proof nodes for second leaf
        let second_proof = proof.matching_nodes_sorted(&second_key);

        // Verify second leaf exists
        assert_eq!(
            verify_proof(
                root,
                second_key.clone(),
                Some(second_value.to_vec()),
                true,
                second_proof.iter().map(|(_, node)| node)
            ),
            Ok(())
        );
        // verify public version does not exist
        assert!(
            verify_proof(
                root,
                second_key.clone(),
                Some(second_value.to_vec()),
                false,
                second_proof.iter().map(|(_, node)| node)
            )
            .is_err()
        );
    }

    #[test]
    fn non_existent_proof_verification() {
        let is_priavte = false;
        let range = 0..=0xf;
        let target = Nibbles::unpack(B256::with_last_byte(0xff));

        let retainer = ProofRetainer::from_iter([target]);
        let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);
        for key in range.clone() {
            let hash = B256::with_last_byte(key);
            hash_builder.add_leaf(Nibbles::unpack(hash), &hash[..], false);
        }
        let root = hash_builder.root();
        assert_eq!(
            root,
            triehash_trie_root(range.map(|b| (B256::with_last_byte(b), B256::with_last_byte(b))))
        );

        let proof = hash_builder.take_proof_nodes().into_nodes_sorted();
        assert_eq!(
            verify_proof(root, target, None, is_priavte, proof.iter().map(|(_, node)| node)),
            Ok(())
        );
    }

    #[test]
    fn proof_verification_with_divergent_node() {
        let is_private = false;
        let existing_keys = [
            hex!("0000000000000000000000000000000000000000000000000000000000000000"),
            hex!("3a00000000000000000000000000000000000000000000000000000000000000"),
            hex!("3c15000000000000000000000000000000000000000000000000000000000000"),
        ];
        let target = Nibbles::unpack(
            B256::from_str("0x3c19000000000000000000000000000000000000000000000000000000000000")
                .unwrap()
                .as_slice(),
        );
        let value = B256::with_last_byte(1);

        // Build trie without a target and retain proof first.
        let retainer = ProofRetainer::from_iter([target]);
        let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);
        for key in &existing_keys {
            hash_builder.add_leaf(Nibbles::unpack(B256::from_slice(key)), &value[..], false);
        }
        let root = hash_builder.root();
        assert_eq!(
            root,
            triehash_trie_root(existing_keys.map(|key| (B256::from_slice(&key), value)))
        );
        let proof = hash_builder.take_proof_nodes();
        assert_eq!(proof, ProofNodes::from_iter([
            (Nibbles::default(), Bytes::from_str("f851a0c530c099d779362b6bd0be05039b51ccd0a8ed39e0b2abacab8fe0e3441251878080a07d4ee4f073ae7ce32a6cbcdb015eb73dd2616f33ed2e9fb6ba51c1f9ad5b697b80808080808080808080808080").unwrap()),
            (Nibbles::from_iter_unchecked(vec![0x3]), Bytes::from_str("f85180808080808080808080a057fcbd3f97b1093cd39d0f58dafd5058e2d9f79a419e88c2498ff3952cb11a8480a07520d69a83a2bdad373a68b2c9c8c0e1e1c99b6ec80b4b933084da76d644081980808080").unwrap()),
            (Nibbles::from_iter_unchecked(vec![0x3, 0xc]), Bytes::from_str("f842a02015000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000001").unwrap())
        ]));
        assert_eq!(
            verify_proof(
                root,
                target,
                None,
                is_private,
                proof.into_nodes_sorted().iter().map(|(_, node)| node)
            ),
            Ok(())
        );

        let retainer = ProofRetainer::from_iter([target]);
        let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);
        for key in &existing_keys {
            hash_builder.add_leaf(Nibbles::unpack(B256::from_slice(key)), &value[..], false);
        }
        hash_builder.add_leaf(target, &value[..], false);
        let root = hash_builder.root();
        assert_eq!(
            root,
            triehash_trie_root(
                existing_keys
                    .into_iter()
                    .map(|key| (B256::from_slice(&key), value))
                    .chain([(B256::from_slice(&target.pack()), value)])
            )
        );
        let proof = hash_builder.take_proof_nodes();
        assert_eq!(proof, ProofNodes::from_iter([
            (Nibbles::default(), Bytes::from_str("f851a0c530c099d779362b6bd0be05039b51ccd0a8ed39e0b2abacab8fe0e3441251878080a0abd80d939392f6d222f8becc15f8c6f0dbbc6833dd7e54bfbbee0c589b7fd40380808080808080808080808080").unwrap()),
            (Nibbles::from_iter_unchecked(vec![0x3]), Bytes::from_str("f85180808080808080808080a057fcbd3f97b1093cd39d0f58dafd5058e2d9f79a419e88c2498ff3952cb11a8480a09e7b3788773773f15e26ad07b72a2c25a6374bce256d9aab6cea48fbc77d698180808080").unwrap()),
            (Nibbles::from_iter_unchecked(vec![0x3, 0xc]), Bytes::from_str("e211a0338ac0a453edb0e40a23a70aee59e02a6c11597c34d79a5ba94da8eb20dd4d52").unwrap()),
            (Nibbles::from_iter_unchecked(vec![0x3, 0xc, 0x1]), Bytes::from_str("f8518080808080a020dc5b33292bfad9013bf123f7faf1efcc5c8e00c894177fc0bfb447daef522f808080a020dc5b33292bfad9013bf123f7faf1efcc5c8e00c894177fc0bfb447daef522f80808080808080").unwrap()),
            (Nibbles::from_iter_unchecked(vec![0x3, 0xc, 0x1, 0x9]), Bytes::from_str("f8419f20000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000001").unwrap()),
        ]));
        assert_eq!(
            verify_proof(
                root,
                target,
                Some(value.to_vec()),
                is_private,
                proof.into_nodes_sorted().iter().map(|(_, node)| node)
            ),
            Ok(())
        );
    }

    #[test]
    fn extension_root_trie_proof_verification() {
        let is_private = false;
        let range = 0..=0xff;
        let target = Nibbles::unpack(B256::with_last_byte(0x42));
        let target_value = B256::with_last_byte(0x42);

        let retainer = ProofRetainer::from_iter([target]);
        let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);
        for key in range.clone() {
            let hash = B256::with_last_byte(key);
            hash_builder.add_leaf(Nibbles::unpack(hash), &hash[..], false);
        }
        let root = hash_builder.root();
        assert_eq!(
            root,
            triehash_trie_root(range.map(|b| (B256::with_last_byte(b), B256::with_last_byte(b))))
        );

        let proof = hash_builder.take_proof_nodes().into_nodes_sorted();
        assert_eq!(
            verify_proof(
                root,
                target,
                Some(target_value.to_vec()),
                is_private,
                proof.iter().map(|(_, node)| node)
            ),
            Ok(())
        );
    }

    #[test]
    fn wide_trie_proof_verification() {
        let is_private = false;
        let range = 0..=0xff;
        let target1 = Nibbles::unpack(B256::repeat_byte(0x42));
        let target1_value = B256::repeat_byte(0x42);
        let target2 = Nibbles::unpack(B256::repeat_byte(0xff));
        let target2_value = B256::repeat_byte(0xff);

        let retainer = ProofRetainer::from_iter([target1, target2]);
        let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);
        for key in range.clone() {
            let hash = B256::repeat_byte(key);
            hash_builder.add_leaf(Nibbles::unpack(hash), &hash[..], false);
        }
        let root = hash_builder.root();
        assert_eq!(
            root,
            triehash_trie_root(range.map(|b| (B256::repeat_byte(b), B256::repeat_byte(b))))
        );

        let proof = hash_builder.take_proof_nodes();

        assert_eq!(
            verify_proof(
                root,
                target1,
                Some(target1_value.to_vec()),
                is_private,
                proof.matching_nodes_sorted(&target1).iter().map(|(_, node)| node)
            ),
            Ok(())
        );

        assert_eq!(
            verify_proof(
                root,
                target2,
                Some(target2_value.to_vec()),
                is_private,
                proof.matching_nodes_sorted(&target2).iter().map(|(_, node)| node)
            ),
            Ok(())
        );
    }

    #[test]
    fn proof_verification_with_node_encoded_in_place() {
        let is_private = false;
        // Building a trie with a leaf, branch, and extension encoded in place:
        //
        // - node `2a`: 0x64
        // - node `32a`: 0x64
        // - node `33b`: 0x64
        // - node `412a`: 0x64
        // - node `413b`: 0x64
        //
        // This trie looks like:
        //
        // f83f => list len = 63
        //    80
        //    80
        //    c2 => list len = 2 (leaf encoded in-place)
        //       3a => odd leaf
        //       64 => leaf node value
        //    d5 => list len = 21 (branch encoded in-place)
        //       80
        //       80
        //       c2 => list len = 2 (leaf node encoded in-place)
        //          3a => odd leaf
        //          64 leaf node value
        //       c2 => list len = 2 (leaf node encoded in-place)
        //          3b => odd leaf
        //          64 leaf node value
        //       80
        //       80
        //       80
        //       80
        //       80
        //       80
        //       80
        //       80
        //       80
        //       80
        //       80
        //       80
        //       80
        //    d7 => list len = 23 (extension encoded in-place)
        //       11 => odd extension
        //       d5 => list len = 21 (branch encoded in-place)
        //          80
        //          80
        //          c2 => list len = 2 (leaf node encoded in-place)
        //             3a => odd leaf
        //             64 leaf node value
        //          c2 => list len = 2 (leaf node encoded in-place)
        //             3b => odd leaf
        //             64 leaf node value
        //          80
        //          80
        //          80
        //          80
        //          80
        //          80
        //          80
        //          80
        //          80
        //          80
        //          80
        //          80
        //          80
        //    80
        //    80
        //    80
        //    80
        //    80
        //    80
        //    80
        //    80
        //    80
        //    80
        //    80
        //    80
        //
        // Flattened:
        // f83f8080c23a64d58080c23a64c23b6480808080808080808080808080d711d58080c23a64c23b6480808080808080808080808080808080808080808080808080
        //
        // Root hash:
        // 67dbae3a9cc1f4292b0739fa1bcb7f9e6603a6a138444656ec674e273417c918

        let mut buffer = vec![];

        let value = vec![0x64];
        let child_leaf =
            TrieNode::Leaf(LeafNode::new(Nibbles::from_nibbles([0xa]), value.clone(), false));

        let child_branch = TrieNode::Branch(BranchNode::new(
            vec![
                {
                    buffer.clear();
                    TrieNode::Leaf(LeafNode::new(
                        Nibbles::from_nibbles([0xa]),
                        value.clone(),
                        false,
                    ))
                    .rlp(&mut buffer)
                },
                {
                    buffer.clear();
                    TrieNode::Leaf(LeafNode::new(Nibbles::from_nibbles([0xb]), value, false))
                        .rlp(&mut buffer)
                },
            ],
            TrieMask::new(0b0000000000001100_u16),
        ));

        let child_extension =
            TrieNode::Extension(ExtensionNode::new(Nibbles::from_nibbles([0x1]), {
                buffer.clear();
                child_branch.rlp(&mut buffer)
            }));

        let root_branch = TrieNode::Branch(BranchNode::new(
            vec![
                {
                    buffer.clear();
                    child_leaf.rlp(&mut buffer)
                },
                {
                    buffer.clear();
                    child_branch.rlp(&mut buffer)
                },
                {
                    buffer.clear();
                    child_extension.rlp(&mut buffer)
                },
            ],
            TrieMask::new(0b0000000000011100_u16),
        ));

        let mut root_encoded = vec![];
        root_branch.encode(&mut root_encoded);

        // Just to make sure our manual encoding above is correct
        assert_eq!(
            root_encoded,
            hex!(
                "f83f8080c23a64d58080c23a64c23b6480808080808080808080808080d711d58080c23a64c23b6480808080808080808080808080808080808080808080808080"
            )
        );

        let root_hash = B256::from_slice(&hex!(
            "67dbae3a9cc1f4292b0739fa1bcb7f9e6603a6a138444656ec674e273417c918"
        ));
        let root_encoded = Bytes::from(root_encoded);
        let proof = vec![&root_encoded];

        // Node `2a`: 0x64
        verify_proof(
            root_hash,
            Nibbles::from_nibbles([0x2, 0xa]),
            Some(vec![0x64]),
            is_private,
            proof.clone(),
        )
        .unwrap();

        // Node `32a`: 0x64
        verify_proof(
            root_hash,
            Nibbles::from_nibbles([0x3, 0x2, 0xa]),
            Some(vec![0x64]),
            is_private,
            proof.clone(),
        )
        .unwrap();

        // Node `33b`: 0x64
        verify_proof(
            root_hash,
            Nibbles::from_nibbles([0x3, 0x3, 0xb]),
            Some(vec![0x64]),
            is_private,
            proof.clone(),
        )
        .unwrap();

        // Node `412a`: 0x64
        verify_proof(
            root_hash,
            Nibbles::from_nibbles([0x4, 0x1, 0x2, 0xa]),
            Some(vec![0x64]),
            is_private,
            proof.clone(),
        )
        .unwrap();

        // Node `413b`: 0x64
        verify_proof(
            root_hash,
            Nibbles::from_nibbles([0x4, 0x1, 0x3, 0xb]),
            Some(vec![0x64]),
            is_private,
            proof.clone(),
        )
        .unwrap();
    }

    /// Regression test for audit finding: malicious proof with an inline extension node
    /// whose child is a leaf (not a branch) should return an error instead of panicking.
    #[test]
    fn malicious_proof_unexpected_extension_child_returns_error() {
        let leaf = LeafNode::new(Nibbles::from_nibbles([0x2]), vec![0x01], false);
        let mut leaf_rlp = Vec::new();
        let leaf_node = leaf.as_ref().rlp(&mut leaf_rlp);

        let extension = ExtensionNode::new(Nibbles::from_nibbles([0x1]), leaf_node);
        let mut extension_rlp = Vec::new();
        let extension_node = extension.as_ref().rlp(&mut extension_rlp);
        assert!(extension_rlp.len() < 32, "extension node should be inline");

        let other_child = RlpNode::word_rlp(&B256::repeat_byte(0x11));
        let state_mask = TrieMask::from_nibble(0) | TrieMask::from_nibble(1);
        let branch = BranchNode::new(vec![extension_node, other_child], state_mask);

        let mut branch_rlp = Vec::new();
        branch.as_ref().rlp(&mut branch_rlp);
        assert!(branch_rlp.len() >= 32, "branch node should be hashed at root");

        let root = alloy_primitives::keccak256(&branch_rlp);
        let proof = vec![Bytes::from(branch_rlp)];
        let key = Nibbles::from_nibbles([0x0]);

        // Before the fix, this would panic with `unreachable!` instead of returning an error.
        let result = verify_proof(root, key, None, false, proof.iter());
        assert!(result.is_err(), "should return error, not panic");
    }

    #[test]
    fn empty_root_value_mismatch_uses_expected_private() {
        let key = Nibbles::unpack(B256::repeat_byte(42));
        let proof = vec![Bytes::from([EMPTY_STRING_CODE])];
        let result = verify_proof(EMPTY_ROOT_HASH, key, Some(vec![0x01]), false, proof.iter());
        assert_eq!(
            result,
            Err(ProofVerificationError::ValueMismatch {
                path: key,
                got: None,
                expected: Some(Bytes::from(vec![0x01])),
                got_private: false,
                expected_private: false,
            })
        );
    }

    #[test]
    fn empty_proof_with_trailing_nodes_is_rejected() {
        // Demonstrates the bug: a proof like [EMPTY, junk...] is accepted as a valid
        // exclusion proof when root == EMPTY_ROOT_HASH and expected_value == None.
        // The trailing junk bytes should cause verification to fail.
        let key = Nibbles::unpack(B256::repeat_byte(42));
        let proof_with_junk = vec![Bytes::from([EMPTY_STRING_CODE]), Bytes::from(vec![0xDE, 0xAD])];
        let result = verify_proof(EMPTY_ROOT_HASH, key, None, false, proof_with_junk.iter());
        // After the fix, this should be Err (trailing proof nodes).
        // Before the fix, this incorrectly returns Ok(()).
        assert!(result.is_err(), "proof with trailing nodes after empty node should be rejected");
    }

    #[test]
    fn private_inplace_leaf_proof_verification() {
        // Same trie structure as proof_verification_with_node_encoded_in_place,
        // but the in-place leaf at nibble 0x2 is marked private.
        // This tests that process_branch correctly updates the privacy flag
        // for in-place encoded leaves.
        //
        // root (branch)
        //  ├─ 0x2 : leaf (key suffix = [0xa], value=0x64, private=true)   <-- target
        //  ├─ 0x3 : branch (in-place) with leaves [0xa] and [0xb], public
        //  └─ 0x4 : extension [0x1] -> branch (in-place) with leaves [0xa] and [0xb], public

        let mut buffer = vec![];
        let value = vec![0x64];

        // Child at nibble 0x2: a private in-place leaf.
        let child_leaf =
            TrieNode::Leaf(LeafNode::new(Nibbles::from_nibbles([0xa]), value.clone(), true));

        // Child at nibble 0x3: an in-place branch with two public leaves.
        let child_branch = TrieNode::Branch(BranchNode::new(
            vec![
                {
                    buffer.clear();
                    TrieNode::Leaf(LeafNode::new(
                        Nibbles::from_nibbles([0xa]),
                        value.clone(),
                        false,
                    ))
                    .rlp(&mut buffer)
                },
                {
                    buffer.clear();
                    TrieNode::Leaf(LeafNode::new(
                        Nibbles::from_nibbles([0xb]),
                        value.clone(),
                        false,
                    ))
                    .rlp(&mut buffer)
                },
            ],
            TrieMask::new(0b0000000000001100_u16),
        ));

        // Child at nibble 0x4: extension [0x1] -> in-place branch with two public leaves.
        let child_extension =
            TrieNode::Extension(ExtensionNode::new(Nibbles::from_nibbles([0x1]), {
                buffer.clear();
                child_branch.rlp(&mut buffer)
            }));

        let root_branch = TrieNode::Branch(BranchNode::new(
            vec![
                {
                    buffer.clear();
                    child_leaf.rlp(&mut buffer)
                },
                {
                    buffer.clear();
                    child_branch.rlp(&mut buffer)
                },
                {
                    buffer.clear();
                    child_extension.rlp(&mut buffer)
                },
            ],
            TrieMask::new(0b0000000000011100_u16),
        ));

        let mut root_encoded = vec![];
        root_branch.encode(&mut root_encoded);

        let root_hash = alloy_primitives::keccak256(&root_encoded);
        let root_encoded = Bytes::from(root_encoded);
        let proof = vec![&root_encoded];

        // Private in-place leaf at path [0x2, 0xa] should verify as private.
        verify_proof(
            root_hash,
            Nibbles::from_nibbles([0x2, 0xa]),
            Some(vec![0x64]),
            true,
            proof.clone(),
        )
        .unwrap();

        // The same leaf should fail verification when claimed to be public.
        assert!(
            verify_proof(
                root_hash,
                Nibbles::from_nibbles([0x2, 0xa]),
                Some(vec![0x64]),
                false,
                proof.clone(),
            )
            .is_err()
        );

        // Public in-place leaves at [0x3, 0x2, 0xa] should still verify as public.
        verify_proof(
            root_hash,
            Nibbles::from_nibbles([0x3, 0x2, 0xa]),
            Some(vec![0x64]),
            false,
            proof.clone(),
        )
        .unwrap();

        // Public in-place leaf via extension at [0x4, 0x1, 0x2, 0xa] should verify as public.
        verify_proof(
            root_hash,
            Nibbles::from_nibbles([0x4, 0x1, 0x2, 0xa]),
            Some(vec![0x64]),
            false,
            proof.clone(),
        )
        .unwrap();
    }

    #[test]
    #[cfg(feature = "arbitrary")]
    #[cfg_attr(miri, ignore = "no proptest")]
    fn arbitrary_proof_verification() {
        use proptest::prelude::*;

        proptest!(|(state: std::collections::BTreeMap<B256, alloy_primitives::U256>)| {
            let hashed = state.into_iter()
                .map(|(k, v)| (k, alloy_rlp::encode(v).to_vec()))
                // Collect into a btree map to sort the data
                .collect::<std::collections::BTreeMap<_, _>>();

            let retainer = ProofRetainer::from_iter(hashed.clone().into_keys().map(Nibbles::unpack));
            let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);
            for (key, value) in hashed.clone() {
                hash_builder.add_leaf(Nibbles::unpack(key), &value, false);
            }

            let root = hash_builder.root();
            assert_eq!(root, triehash_trie_root(&hashed));

            let proofs = hash_builder.take_proof_nodes();
            for (key, value) in hashed {
                let nibbles = Nibbles::unpack(key);
                assert_eq!(verify_proof(root, nibbles, Some(value), false, proofs.matching_nodes_sorted(&nibbles).iter().map(|(_, node)| node)), Ok(()));
            }
        });
    }

    /// Unified property test for proof verification with privacy flags.
    ///
    /// Uses stratified sampling via `prop_oneof!` for value sizes:
    /// - Small values: 0-0xFFFFFF (1-4 byte RLP)
    /// - Large values: any U256
    /// - Privacy flags: random true/false
    ///
    /// Note on in-place encoding: With B256 keys (64 nibbles), leaves are ~36+ bytes
    /// due to path encoding, so in-place leaf encoding does not occur here. The unit
    /// test `private_inplace_leaf_proof_verification` covers in-place scenarios using
    /// handcrafted nodes that bypass HashBuilder/ProofRetainer. This is the correct
    /// approach because:
    /// 1. HashBuilder is designed for 64-nibble storage trie keys
    /// 2. ProofRetainer has edge cases with small tries (potential separate bug)
    /// 3. Verification code must handle any valid proof, including attacker-crafted ones with short
    ///    keys - the unit test exercises this path directly
    #[test]
    #[cfg(feature = "arbitrary")]
    #[cfg_attr(miri, ignore = "no proptest")]
    fn prop_mixed_privacy_proof_verification() {
        use proptest::prelude::*;
        use std::collections::BTreeMap;

        // Values: mix of small (compact RLP) and large (full U256 range)
        let value_strategy = prop_oneof![
            // Small values: 1-4 byte RLP
            Just(alloy_primitives::U256::ZERO),
            (1u8..=127).prop_map(alloy_primitives::U256::from),
            (128u32..=0xFFFFFF).prop_map(alloy_primitives::U256::from),
            // Large values: full U256 range
            any::<alloy_primitives::U256>(),
        ];

        proptest!(|(
            entries in prop::collection::vec(
                (any::<B256>(), value_strategy, any::<bool>()),
                2..20
            )
        )| {
            let mut state: BTreeMap<B256, (Vec<u8>, bool)> = BTreeMap::new();
            for (key, value, is_private) in &entries {
                state.insert(*key, (alloy_rlp::encode(value).to_vec(), *is_private));
            }

            let keys: Vec<Nibbles> = state.keys().map(|k| Nibbles::unpack(*k)).collect();
            let retainer = ProofRetainer::from_iter(keys);
            let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);
            for (key, (value, is_private)) in &state {
                hash_builder.add_leaf(Nibbles::unpack(*key), value, *is_private);
            }
            let root = hash_builder.root();
            let proofs = hash_builder.take_proof_nodes();

            for (key, (value, is_private)) in &state {
                let nibbles = Nibbles::unpack(*key);
                let proof_nodes = proofs.matching_nodes_sorted(&nibbles);

                // Correct privacy flag should verify
                let correct = verify_proof(
                    root,
                    nibbles,
                    Some(value.clone()),
                    *is_private,
                    proof_nodes.iter().map(|(_, node)| node),
                );
                prop_assert!(correct.is_ok(), "Correct privacy flag should verify: {:?}", correct);

                // Wrong privacy flag must fail
                let wrong = verify_proof(
                    root,
                    nibbles,
                    Some(value.clone()),
                    !is_private,
                    proof_nodes.iter().map(|(_, node)| node),
                );
                prop_assert!(wrong.is_err(), "Wrong privacy flag must fail");
            }
        });
    }

    #[test]
    fn reject_oversized_proof_node() {
        let key = Nibbles::unpack(B256::repeat_byte(0x42));
        let root = B256::repeat_byte(0x01);

        // Create a proof node that exceeds MAX_PROOF_NODE_SIZE.
        let oversized_node = Bytes::from(vec![0xaa; MAX_PROOF_NODE_SIZE + 1]);
        let proof = vec![oversized_node];

        let result = verify_proof(root, key, Some(vec![0x42]), false, proof.iter());
        assert_eq!(
            result,
            Err(ProofVerificationError::ProofNodeTooLarge {
                got: MAX_PROOF_NODE_SIZE + 1,
                max: MAX_PROOF_NODE_SIZE,
            })
        );
    }

    #[test]
    fn reject_too_many_proof_nodes() {
        let key = Nibbles::unpack(B256::repeat_byte(0x42));
        let root = B256::repeat_byte(0x01);

        // Create a proof with more nodes than MAX_PROOF_NODES.
        // The nodes don't need to be valid RLP because the count check
        // happens before decoding.
        let dummy_node = Bytes::from(vec![0xc0]); // minimal RLP empty list
        let proof: Vec<Bytes> = (0..MAX_PROOF_NODES + 1).map(|_| dummy_node.clone()).collect();

        let result = verify_proof(root, key, Some(vec![0x42]), false, proof.iter());
        assert_eq!(
            result,
            Err(ProofVerificationError::TooManyProofNodes {
                got: MAX_PROOF_NODES + 1,
                max: MAX_PROOF_NODES,
            })
        );
    }

    #[test]
    fn accept_proof_at_max_node_size() {
        // A node exactly at MAX_PROOF_NODE_SIZE should NOT be rejected by the size check.
        // It will fail for other reasons (invalid RLP, root mismatch, etc.) but not size.
        let key = Nibbles::unpack(B256::repeat_byte(0x42));
        let root = B256::repeat_byte(0x01);

        let node = Bytes::from(vec![0xaa; MAX_PROOF_NODE_SIZE]);
        let proof = vec![node];

        let result = verify_proof(root, key, Some(vec![0x42]), false, proof.iter());
        // Should not be ProofNodeTooLarge - it may fail for other reasons
        assert_ne!(
            result,
            Err(ProofVerificationError::ProofNodeTooLarge {
                got: MAX_PROOF_NODE_SIZE,
                max: MAX_PROOF_NODE_SIZE,
            })
        );
    }

    #[test]
    fn exclusion_proof_near_private_leaf_should_verify() {
        // Regression test: exclusion proofs should not check the privacy flag of
        // adjacent leaves where the proof terminates.
        //
        // Trie only contains 2 leaves:
        //
        // root
        //  |
        //  +-- 0x00...10 (public leaf)
        //  |
        //  +-- 0x00...20 (private leaf)
        //
        // We create 2 exclusion proofs for targets that diverge at the last nibble:
        // - 0x00...11 should terminate at 0x00...10 (public leaf) and verify.
        // - 0x00...21 should terminate at 0x00...20 (private leaf) and should also verify.
        let public_key = Nibbles::unpack(B256::with_last_byte(0x10));
        let private_key = Nibbles::unpack(B256::with_last_byte(0x20));
        let public_value = B256::with_last_byte(0x10);
        let private_value = B256::with_last_byte(0x20);
        let target_near_public = Nibbles::unpack(B256::with_last_byte(0x11));
        let target_near_private = Nibbles::unpack(B256::with_last_byte(0x21));

        let retainer = ProofRetainer::from_iter([target_near_public, target_near_private]);
        let mut hash_builder = HashBuilder::default().with_proof_retainer(retainer);
        hash_builder.add_leaf(public_key, &public_value[..], false);
        hash_builder.add_leaf(private_key, &private_value[..], true);

        let root = hash_builder.root();
        let proofs = hash_builder.take_proof_nodes();

        // Exclusion proof near public leaf should verify
        let public_proof = proofs.matching_nodes_sorted(&target_near_public);
        let public_result = verify_proof(
            root,
            target_near_public,
            None,
            false,
            public_proof.iter().map(|(_, node)| node),
        );
        assert!(
            public_result.is_ok(),
            "expected exclusion near public leaf to verify, got: {public_result:?}"
        );

        // Exclusion proof near private leaf should also verify (this was the bug)
        let private_proof = proofs.matching_nodes_sorted(&target_near_private);
        let private_result = verify_proof(
            root,
            target_near_private,
            None,
            false,
            private_proof.iter().map(|(_, node)| node),
        );
        assert!(
            private_result.is_ok(),
            "expected exclusion near private leaf to verify, got: {private_result:?}"
        );
    }
}
