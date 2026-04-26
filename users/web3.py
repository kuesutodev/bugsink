import base64
import binascii
import os
from datetime import timedelta

import base58
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import is_address, to_checksum_address
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from django.conf import settings
from django.core.exceptions import ValidationError
from django.db import transaction
from django.utils import timezone

from .models import Web3Address, Web3LoginChallenge


def normalize_web3_address(chain, address):
    chain = str(chain).lower().strip()
    address = str(address).strip()

    if chain == Web3Address.CHAIN_EVM:
        if not is_address(address):
            raise ValidationError("Invalid EVM address")
        return chain, to_checksum_address(address)

    if chain == Web3Address.CHAIN_SOL:
        try:
            decoded = base58.b58decode(address)
        except ValueError as e:
            raise ValidationError("Invalid Solana address") from e
        if len(decoded) != 32:
            raise ValidationError("Invalid Solana address")
        return chain, base58.b58encode(decoded).decode("ascii")

    raise ValidationError("Unknown web3 chain")


def parse_allowlist_line(line):
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    if ":" in line:
        prefix, address = line.split(":", 1)
        prefix = prefix.lower().strip()
        if prefix in [Web3Address.CHAIN_EVM, "ethereum"]:
            return normalize_web3_address(Web3Address.CHAIN_EVM, address)
        if prefix in [Web3Address.CHAIN_SOL, "solana"]:
            return normalize_web3_address(Web3Address.CHAIN_SOL, address)

    if line.startswith("0x"):
        return normalize_web3_address(Web3Address.CHAIN_EVM, line)

    return normalize_web3_address(Web3Address.CHAIN_SOL, line)


def sync_web3_allowlist(path=None):
    path = path or settings.BASE_DIR / "allowlist.txt"
    if not os.path.exists(path):
        return 0

    seen = set()
    with open(path) as f:
        for nr, line in enumerate(f, start=1):
            try:
                parsed = parse_allowlist_line(line)
            except ValidationError as e:
                raise ValidationError(f"allowlist.txt line {nr}: {e}") from e

            if parsed is None:
                continue

            chain, normalized_address = parsed
            seen.add((chain, normalized_address))

    with transaction.atomic():
        Web3Address.objects.update(is_allowed=False)
        for chain, normalized_address in seen:
            Web3Address.objects.update_or_create(
                chain=chain,
                normalized_address=normalized_address,
                defaults={
                    "address": normalized_address,
                    "is_allowed": True,
                },
            )

    return len(seen)


def build_challenge_message(chain, address, purpose, nonce):
    return "\n".join([
        "Bugsink web3 authentication",
        f"Action: {purpose}",
        f"Chain: {chain}",
        f"Address: {address}",
        f"Nonce: {nonce}",
        f"Issued At: {timezone.now().isoformat()}",
    ])


def create_challenge(chain, address, purpose):
    chain, normalized_address = normalize_web3_address(chain, address)
    nonce = Web3LoginChallenge._meta.get_field("nonce").get_default()
    message = build_challenge_message(chain, normalized_address, purpose, nonce)
    return Web3LoginChallenge.objects.create(
        chain=chain,
        address=normalized_address,
        normalized_address=normalized_address,
        purpose=purpose,
        nonce=nonce,
        message=message,
        expires_at=timezone.now() + timedelta(minutes=5),
    )


def verify_challenge_signature(challenge, signature):
    if challenge.chain == Web3Address.CHAIN_EVM:
        try:
            recovered = Account.recover_message(encode_defunct(text=challenge.message), signature=signature)
            return to_checksum_address(recovered) == challenge.normalized_address
        except Exception:
            return False

    if challenge.chain == Web3Address.CHAIN_SOL:
        public_key = base58.b58decode(challenge.normalized_address)
        try:
            try:
                raw_signature = base64.b64decode(signature, validate=True)
            except (binascii.Error, ValueError):
                raw_signature = base58.b58decode(signature)
            VerifyKey(public_key).verify(challenge.message.encode("utf-8"), raw_signature)
            return True
        except (BadSignatureError, ValueError):
            return False

    return False


def password_login_allowed(user_model):
    admins = user_model.objects.filter(is_active=True, is_superuser=True)
    return not admins.exists() or admins.exclude(web3_addresses__isnull=False).exists()


def admin_uses_web3(user):
    return user.is_superuser and user.web3_addresses.exists()


def can_remove_web3_address(user, address):
    if user.web3_addresses.count() <= 1:
        return False
    if address.is_allowed and user.web3_addresses.filter(is_allowed=True).count() <= 1:
        return False
    return True
