import glob
import sys
import yaml

import ckzg

###############################################################################
# Constants
###############################################################################

# EIP-4844
BLOB_TO_KZG_COMMITMENT_TESTS = "../../tests/blob_to_kzg_commitment/*/*/data.yaml"
COMPUTE_KZG_PROOF_TESTS = "../../tests/compute_kzg_proof/*/*/data.yaml"
COMPUTE_BLOB_KZG_PROOF_TESTS = "../../tests/compute_blob_kzg_proof/*/*/data.yaml"
VERIFY_KZG_PROOF_TESTS = "../../tests/verify_kzg_proof/*/*/data.yaml"
VERIFY_BLOB_KZG_PROOF_TESTS = "../../tests/verify_blob_kzg_proof/*/*/data.yaml"
VERIFY_BLOB_KZG_PROOF_BATCH_TESTS = "../../tests/verify_blob_kzg_proof_batch/*/*/data.yaml"

# EIP-7594
COMPUTE_CELLS_TESTS = "../../tests/compute_cells/*/*/data.yaml"
COMPUTE_CELLS_AND_KZG_PROOFS_TESTS = "../../tests/compute_cells_and_kzg_proofs/*/*/data.yaml"
RECOVER_CELLS_AND_KZG_PROOFS_TESTS = "../../tests/recover_cells_and_kzg_proofs/*/*/data.yaml"
VERIFY_CELL_KZG_PROOF_BATCH_TESTS = "../../tests/verify_cell_kzg_proof_batch/*/*/data.yaml"


###############################################################################
# Helper Functions
###############################################################################

def bytes_from_hex(hexstring):
    return bytes.fromhex(hexstring.replace("0x", ""))


###############################################################################
# Tests
###############################################################################

def test_blob_to_kzg_commitment(ts):
    test_files = glob.glob(BLOB_TO_KZG_COMMITMENT_TESTS)
    assert len(test_files) > 0

    for test_file in test_files:
        with open(test_file, "r") as f:
            test = yaml.safe_load(f)

        blob = bytes_from_hex(test["input"]["blob"])

        try:
            commitment = ckzg.blob_to_kzg_commitment(blob, ts)
        except:
            assert test["output"] is None
            continue

        expected_commitment = bytes_from_hex(test["output"])
        assert commitment == expected_commitment, f"{test_file}\n{commitment.hex()=}\n{expected_commitment.hex()=}"


def test_compute_kzg_proof(ts):
    test_files = glob.glob(COMPUTE_KZG_PROOF_TESTS)
    assert len(test_files) > 0

    for test_file in test_files:
        with open(test_file, "r") as f:
            test = yaml.safe_load(f)

        blob = bytes_from_hex(test["input"]["blob"])
        z = bytes_from_hex(test["input"]["z"])

        try:
            proof, y = ckzg.compute_kzg_proof(blob, z, ts)
        except:
            assert test["output"] is None
            continue

        expected_proof = bytes_from_hex(test["output"][0])
        assert proof == expected_proof, f"{test_file}\n{proof.hex()=}\n{expected_proof.hex()=}"
        expected_y = bytes_from_hex(test["output"][1])
        assert y == expected_y, f"{test_file}\n{y.hex()=}\n{expected_y.hex()=}"


def test_compute_blob_kzg_proof(ts):
    test_files = glob.glob(COMPUTE_BLOB_KZG_PROOF_TESTS)
    assert len(test_files) > 0

    for test_file in test_files:
        with open(test_file, "r") as f:
            test = yaml.safe_load(f)

        blob = bytes_from_hex(test["input"]["blob"])
        commitment = bytes_from_hex(test["input"]["commitment"])

        try:
            proof = ckzg.compute_blob_kzg_proof(blob, commitment, ts)
        except:
            assert test["output"] is None
            continue

        expected_proof = bytes_from_hex(test["output"])
        assert proof == expected_proof, f"{test_file}\n{proof.hex()=}\n{expected_proof.hex()=}"


def test_verify_kzg_proof(ts):
    test_files = glob.glob(VERIFY_KZG_PROOF_TESTS)
    assert len(test_files) > 0

    for test_file in test_files:
        with open(test_file, "r") as f:
            test = yaml.safe_load(f)

        commitment = bytes_from_hex(test["input"]["commitment"])
        z = bytes_from_hex(test["input"]["z"])
        y = bytes_from_hex(test["input"]["y"])
        proof = bytes_from_hex(test["input"]["proof"])

        try:
            valid = ckzg.verify_kzg_proof(commitment, z, y, proof, ts)
        except:
            assert test["output"] is None
            continue

        expected_valid = test["output"]
        assert valid == expected_valid, f"{test_file}\n{valid=}\n{expected_valid=}"


def test_verify_blob_kzg_proof(ts):
    test_files = glob.glob(VERIFY_BLOB_KZG_PROOF_TESTS)
    assert len(test_files) > 0

    for test_file in test_files:
        with open(test_file, "r") as f:
            test = yaml.safe_load(f)

        blob = bytes_from_hex(test["input"]["blob"])
        commitment = bytes_from_hex(test["input"]["commitment"])
        proof = bytes_from_hex(test["input"]["proof"])

        try:
            valid = ckzg.verify_blob_kzg_proof(blob, commitment, proof, ts)
        except:
            assert test["output"] is None
            continue

        expected_valid = test["output"]
        assert valid == expected_valid, f"{test_file}\n{valid=}\n{expected_valid=}"


def test_verify_blob_kzg_proof_batch(ts):
    test_files = glob.glob(VERIFY_BLOB_KZG_PROOF_BATCH_TESTS)
    assert len(test_files) > 0

    for test_file in test_files:
        with open(test_file, "r") as f:
            test = yaml.safe_load(f)

        blobs = b"".join(map(bytes_from_hex, test["input"]["blobs"]))
        commitments = b"".join(map(bytes_from_hex, test["input"]["commitments"]))
        proofs = b"".join(map(bytes_from_hex, test["input"]["proofs"]))

        try:
            valid = ckzg.verify_blob_kzg_proof_batch(blobs, commitments, proofs, ts)
        except:
            assert test["output"] is None
            continue

        expected_valid = test["output"]
        assert valid == expected_valid, f"{test_file}\n{valid=}\n{expected_valid=}"


def test_compute_cells(ts):
    test_files = glob.glob(COMPUTE_CELLS_TESTS)
    assert len(test_files) > 0

    for test_file in test_files:
        with open(test_file, "r") as f:
            test = yaml.safe_load(f)

        blob = bytes_from_hex(test["input"]["blob"])

        try:
            cells = ckzg.compute_cells(blob, ts)
        except:
            assert test["output"] is None
            continue

        expected_cells = list(map(bytes_from_hex, test["output"]))
        assert cells == expected_cells, f"{test_file}\n{cells=}\n{expected_cells=}"


def test_compute_cells_and_kzg_proofs(ts):
    test_files = glob.glob(COMPUTE_CELLS_AND_KZG_PROOFS_TESTS)
    assert len(test_files) > 0

    for test_file in test_files:
        with open(test_file, "r") as f:
            test = yaml.safe_load(f)

        blob = bytes_from_hex(test["input"]["blob"])

        try:
            cells, proofs = ckzg.compute_cells_and_kzg_proofs(blob, ts)
        except:
            assert test["output"] is None
            continue

        expected_cells = list(map(bytes_from_hex, test["output"][0]))
        assert cells == expected_cells, f"{test_file}\n{cells=}\n{expected_cells=}"
        expected_proofs = list(map(bytes_from_hex, test["output"][1]))
        assert proofs == expected_proofs, f"{test_file}\n{cells=}\n{expected_proofs=}"


def test_recover_cells_and_kzg_proofs(ts):
    test_files = glob.glob(RECOVER_CELLS_AND_KZG_PROOFS_TESTS)
    assert len(test_files) > 0

    for test_file in test_files:
        with open(test_file, "r") as f:
            test = yaml.safe_load(f)

        cell_indices = test["input"]["cell_indices"]
        cells = list(map(bytes_from_hex, test["input"]["cells"]))

        try:
            recovered_cells, recovered_proofs = ckzg.recover_cells_and_kzg_proofs(cell_indices, cells, ts)
        except:
            assert test["output"] is None
            continue

        expected_cells = list(map(bytes_from_hex, test["output"][0]))
        assert recovered_cells == expected_cells, f"{test_file}\n{cells=}\n{expected_cells=}"
        expected_proofs = list(map(bytes_from_hex, test["output"][1]))
        assert recovered_proofs == expected_proofs, f"{test_file}\n{cells=}\n{expected_proofs=}"


def test_verify_cell_kzg_proof_batch(ts):
    test_files = glob.glob(VERIFY_CELL_KZG_PROOF_BATCH_TESTS)
    assert len(test_files) > 0

    for test_file in test_files:
        with open(test_file, "r") as f:
            test = yaml.safe_load(f)

        commitments = list(map(bytes_from_hex, test["input"]["commitments"]))
        cell_indices = test["input"]["cell_indices"]
        cells = list(map(bytes_from_hex, test["input"]["cells"]))
        proofs = list(map(bytes_from_hex, test["input"]["proofs"]))

        try:
            valid = ckzg.verify_cell_kzg_proof_batch(commitments, cell_indices, cells, proofs, ts)
        except:
            assert test["output"] is None
            continue

        expected_valid = test["output"]
        assert valid == expected_valid, f"{test_file}\n{valid=}\n{expected_valid=}"


def test_no_reference_leaks(ts):
    # Each object returned inside a tuple must be owned only by that tuple, so
    # once the tuple is unpacked and dropped it has exactly as many references
    # as a fresh local object of the same type (compared against a baseline
    # because sys.getrefcount() results vary between Python versions).
    blob = bytes(131072)  # BYTES_PER_BLOB
    z = bytes(32)  # BYTES_PER_FIELD_ELEMENT

    def refs_like_a_fresh_local(obj, baseline):
        return sys.getrefcount(obj) == sys.getrefcount(baseline)

    proof, y = ckzg.compute_kzg_proof(blob, z, ts)
    fresh_bytes = bytes(48) + b"x"
    assert refs_like_a_fresh_local(proof, fresh_bytes), f"proof leaked: {sys.getrefcount(proof)=}"
    assert refs_like_a_fresh_local(y, fresh_bytes), f"y leaked: {sys.getrefcount(y)=}"

    cells, proofs = ckzg.compute_cells_and_kzg_proofs(blob, ts)
    fresh_list = list(range(3))
    assert refs_like_a_fresh_local(cells, fresh_list), f"cells leaked: {sys.getrefcount(cells)=}"
    assert refs_like_a_fresh_local(proofs, fresh_list), f"proofs leaked: {sys.getrefcount(proofs)=}"

    half = 64  # CELLS_PER_EXT_BLOB // 2
    cells, proofs = ckzg.recover_cells_and_kzg_proofs(list(range(half)), cells[:half], ts)
    assert refs_like_a_fresh_local(cells, fresh_list), f"recovered cells leaked: {sys.getrefcount(cells)=}"
    assert refs_like_a_fresh_local(proofs, fresh_list), f"recovered proofs leaked: {sys.getrefcount(proofs)=}"


###############################################################################
# Main Logic
###############################################################################

if __name__ == "__main__":
    ts = ckzg.load_trusted_setup("../../src/trusted_setup.txt", 0)

    test_blob_to_kzg_commitment(ts)
    test_compute_kzg_proof(ts)
    test_compute_blob_kzg_proof(ts)
    test_verify_kzg_proof(ts)
    test_verify_blob_kzg_proof(ts)
    test_verify_blob_kzg_proof_batch(ts)

    test_compute_cells(ts)
    test_compute_cells_and_kzg_proofs(ts)
    test_recover_cells_and_kzg_proofs(ts)
    test_verify_cell_kzg_proof_batch(ts)

    test_no_reference_leaks(ts)

    print("tests passed")
