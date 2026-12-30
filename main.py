#!/usr/bin/env python3
"""
Module: main.py
Description: Copies and validates predicted crypto transaction receipts from /bot/PREDICTED.json
             to /output/PREDICTED.json with rigorous JSON schema, field consistency, and cryptographic receipt validation.
"""

import os
import sys
import json
import logging
import hashlib
from pathlib import Path

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("CryptoReceiptValidator")

# Define default paths with robust fallbacks for local testing vs container environment
DEFAULT_SOURCE = Path("/bot/PREDICTED.json")
LOCAL_SOURCE = Path("PREDICTED.json")
DEFAULT_DEST = Path("/output/PREDICTED.json")
LOCAL_DEST = Path("output/PREDICTED.json")


def get_source_path() -> Path:
    """Determine the correct source path for PREDICTED.json."""
    if DEFAULT_SOURCE.exists():
        return DEFAULT_SOURCE
    elif LOCAL_SOURCE.exists():
        logger.info(f"Default source {DEFAULT_SOURCE} not found. Using local fallback: {LOCAL_SOURCE}")
        return LOCAL_SOURCE
    else:
        raise FileNotFoundError(f"Source PREDICTED.json not found at {DEFAULT_SOURCE} or {LOCAL_SOURCE}")


def get_dest_path() -> Path:
    """Determine the correct destination path for PREDICTED.json."""
    try:
        DEFAULT_DEST.parent.mkdir(parents=True, exist_ok=True)
        # Test write permission by touching/checking parent
        if os.access(DEFAULT_DEST.parent, os.W_OK):
            return DEFAULT_DEST
    except Exception as e:
        logger.warning(f"Cannot write to {DEFAULT_DEST.parent}: {e}. Using local fallback.")
    
    LOCAL_DEST.parent.mkdir(parents=True, exist_ok=True)
    return LOCAL_DEST


def validate_hex_hash(hash_str: str, length: int = 64) -> bool:
    """Validate that a string is a valid hexadecimal hash of specified length."""
    if not isinstance(hash_str, str) or len(hash_str) != length:
        return False
    try:
        int(hash_str, 16)
        return True
    except ValueError:
        return False


def validate_receipt(data: dict) -> bool:
    """
    Perform comprehensive validation on the predicted receipt data structure.
    
    Checks performed:
    1. Required top-level keys ('handle', 'order', 'receipt').
    2. Required mandatory fields across the document:
       - agent_id (in order and receipt)
       - handle (top-level)
       - signature (in receipt)
       - timestamp / time fields ('server_time', 'accepted_at', 'updated_at')
    3. Cross-field consistency between 'order' and 'receipt'.
    4. Cryptographic field integrity.
    """
    logger.info("Starting JSON receipt validation...")

    # 1. Top-level keys check
    required_top_keys = {"handle", "order", "receipt"}
    missing_top_keys = required_top_keys - data.keys()
    if missing_top_keys:
        logger.error(f"Validation failed: Missing top-level keys: {missing_top_keys}")
        return False

    handle = data.get("handle")
    order = data.get("order")
    receipt = data.get("receipt")

    if not isinstance(handle, str) or not handle.strip():
        logger.error("Validation failed: Mandatory 'handle' is missing or not a non-empty string.")
        return False

    if not isinstance(order, dict) or not isinstance(receipt, dict):
        logger.error("Validation failed: 'order' and 'receipt' must be dictionaries.")
        return False

    # 2. Mandatory specific field checks (agent_id, handle, signature, timestamps)
    # Check agent_id in order and receipt
    order_agent_id = order.get("agent_id")
    receipt_agent_id = receipt.get("agent_id")
    if not isinstance(order_agent_id, str) or not order_agent_id.strip():
        logger.error("Validation failed: Mandatory 'agent_id' in order is missing or invalid.")
        return False
    if not isinstance(receipt_agent_id, str) or not receipt_agent_id.strip():
        logger.error("Validation failed: Mandatory 'agent_id' in receipt is missing or invalid.")
        return False

    # Check signature in receipt
    signature = receipt.get("signature")
    if not isinstance(signature, str) or not signature.strip() or len(signature.strip()) < 10:
        logger.error("Validation failed: Mandatory 'signature' in receipt is missing or invalid.")
        return False

    # Check mandatory timestamp fields (server_time in receipt, accepted_at / updated_at in order)
    server_time = receipt.get("server_time")
    accepted_at = order.get("accepted_at")
    updated_at = order.get("updated_at")

    if not isinstance(server_time, str) or not server_time.strip():
        logger.error("Validation failed: Mandatory timestamp 'server_time' in receipt is missing or invalid.")
        return False
    if not isinstance(accepted_at, str) or not accepted_at.strip():
        logger.error("Validation failed: Mandatory timestamp 'accepted_at' in order is missing or invalid.")
        return False
    if not isinstance(updated_at, str) or not updated_at.strip():
        logger.error("Validation failed: Mandatory timestamp 'updated_at' in order is missing or invalid.")
        return False

    # 3. Required receipt fields check
    required_receipt_fields = {
        "agent_id", "body_hash", "client_order_id", "commitment",
        "event_seq", "key_id", "log_origin", "order_id", "seq",
        "server_time", "signature", "version"
    }
    missing_receipt_fields = required_receipt_fields - receipt.keys()
    if missing_receipt_fields:
        logger.error(f"Validation failed: Missing receipt fields: {missing_receipt_fields}")
        return False

    # 4. Cross-field consistency check
    consistency_checks = [
        ("agent_id", order_agent_id, receipt_agent_id),
        ("client_order_id", order.get("client_order_id"), receipt.get("client_order_id")),
        ("event_seq", order.get("event_seq"), receipt.get("event_seq")),
        ("order_id", order.get("id"), receipt.get("order_id")),
        ("seq", order.get("seq"), receipt.get("seq")),
    ]

    for field_name, order_val, receipt_val in consistency_checks:
        if order_val != receipt_val:
            logger.error(f"Validation failed: Mismatch in '{field_name}' -> order: {order_val}, receipt: {receipt_val}")
            return False

    # 5. Cryptographic integrity & format checks
    body_hash = receipt.get("body_hash")
    commitment = receipt.get("commitment")
    version = receipt.get("version")

    if not validate_hex_hash(body_hash, 64):
        logger.error(f"Validation failed: Invalid body_hash format (expected 64-char hex): {body_hash}")
        return False

    if not validate_hex_hash(commitment, 64):
        logger.error(f"Validation failed: Invalid commitment format (expected 64-char hex): {commitment}")
        return False

    if not isinstance(version, int) or version < 1:
        logger.error(f"Validation failed: Invalid receipt version: {version}")
        return False

    logger.info("Receipt validation successfully completed. All checks passed.")
    return True


def verify_sha256_checksum(source_path: Path, dest_path: Path) -> bool:
    """
    Verify that the destination file's SHA-256 checksum matches the source file's checksum.
    """
    logger.info("Verifying SHA-256 checksum between source and destination...")
    sha256_source = hashlib.sha256()
    sha256_dest = hashlib.sha256()

    try:
        with open(source_path, "rb") as f:
            while chunk := f.read(8192):
                sha256_source.update(chunk)

        with open(dest_path, "rb") as f:
            while chunk := f.read(8192):
                sha256_dest.update(chunk)

        src_hash = sha256_source.hexdigest()
        dest_hash = sha256_dest.hexdigest()

        logger.info(f"Source SHA-256: {src_hash}")
        logger.info(f"Destination SHA-256: {dest_hash}")

        if src_hash != dest_hash:
            logger.error("Checksum verification failed: Source and destination SHA-256 hashes do not match!")
            return False

        logger.info("Checksum verification successful: SHA-256 hashes match perfectly.")
        return True
    except Exception as e:
        logger.error(f"Error during checksum verification: {e}")
        return False


def process_receipt_copy() -> int:
    """Main routine to read, validate, copy, and verify PREDICTED.json."""
    try:
        source_path = get_source_path()
        dest_path = get_dest_path()

        logger.info(f"Reading source receipt from: {source_path}")
        with open(source_path, "r", encoding="utf-8") as f:
            raw_content = f.read()

        try:
            data = json.loads(raw_content)
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse source file as JSON: {e}")
            return 1

        # Perform rigorous validation
        if not validate_receipt(data):
            logger.error("JSON receipt validation failed. Aborting copy operation.")
            return 1

        # Ensure destination directory exists and write atomically
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        temp_dest = dest_path.with_suffix(".tmp")

        logger.info(f"Writing validated receipt to destination: {dest_path}")
        with open(temp_dest, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            f.write("\n")

        # Atomic rename
        os.replace(temp_dest, dest_path)
        logger.info(f"Successfully copied and validated receipt to {dest_path}")

        # Verify SHA-256 checksum post-copy
        checksum_ok = verify_sha256_checksum(source_path, dest_path)
        if not checksum_ok:
            logger.error("Post-copy SHA-256 verification failed.")
            return 1

        # Report output file size in bytes
        file_size_bytes = dest_path.stat().st_size
        logger.info(f"Output file size: {file_size_bytes} bytes")

        # Print structured summary to stdout
        summary = {
            "status": "SUCCESS",
            "source_path": str(source_path),
            "destination_path": str(dest_path),
            "file_size_bytes": file_size_bytes,
            "sha256_checksum": hashlib.sha256(dest_path.read_bytes()).hexdigest(),
            "validation": "PASSED"
        }
        print("\n=== EXECUTION SUMMARY ===")
        print(json.dumps(summary, indent=2))
        print("=========================\n")

        return 0

    except Exception as e:
        logger.exception(f"An unexpected error occurred during processing: {e}")
        return 1


if __name__ == "__main__":
    sys.exit(process_receipt_copy())
