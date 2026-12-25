import base64
import binascii
from dataclasses import dataclass
from datetime import datetime, timedelta
import hashlib
import os
import secrets
from urllib.parse import urlsplit

import base58
from eth_account import Account
from eth_account.messages import encode_defunct
from eth_utils import is_address, to_checksum_address
from nacl.exceptions import BadSignatureError
from nacl.signing import VerifyKey

from django.conf import settings
from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import make_password
from django.core import signing
from django.core.exceptions import ValidationError
from django.db.models import Q
from django.utils import timezone

from bsmain.models import AuthToken
from bugsink.app_settings import get_settings
from bugsink.transaction import immediate_atomic

from .models import Web3Address, Web3LoginChallenge
from django.utils.crypto import constant_time_compare


def normalize_web3_address(chain, address):
    if not isinstance(chain, str) or not isinstance(address, str):
        raise ValidationError("Invalid web3 address")

    chain = chain.lower().strip()
    address = address.strip()
    if not address or len(address) > MAX_WEB3_ADDRESS_LENGTH:
        raise ValidationError("Invalid web3 address")

    if chain == Web3Address.CHAIN_EVM:
        if not is_address(address):
            raise ValidationError("Invalid EVM address")
        return chain, to_checksum_address(address)

    if chain == Web3Address.CHAIN_SOL:
        if len(address) > 64:
            raise ValidationError("Invalid Solana address")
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


def sync_web3_allowlist(path=None, *, allow_empty=False):
    path = (
        path
        or get_settings().WEB3_ALLOWLIST_PATH
        or os.getenv("WEB3_ALLOWLIST_PATH")
        or (settings.BASE_DIR / "allowlist.txt")
    )
    if not os.path.isfile(path):
        raise ValidationError(f"Allowlist file not found: {path}")

    seen = set()
    with open(path, encoding="utf-8") as f:
        for nr, line in enumerate(f, start=1):
            try:
                parsed = parse_allowlist_line(line)
            except ValidationError as e:
                raise ValidationError(f"allowlist.txt line {nr}: {e}") from e

            if parsed is None:
                continue

            chain, normalized_address = parsed
            seen.add((chain, normalized_address))

    if not seen and not allow_empty:
        raise ValidationError("Allowlist is empty; pass --allow-empty to revoke all web3 addresses")

    with immediate_atomic():
        Web3Address.objects.update(is_allowed=False)
        if seen:
            existing = {
                (addr.chain, addr.normalized_address): addr
                for addr in Web3Address.objects.filter(
                    normalized_address__in=[normalized_address for _, normalized_address in seen]
                )
            }
            to_update_pks = []
            to_create = []
            for chain, normalized_address in seen:
                addr = existing.get((chain, normalized_address))
                if addr is not None:
                    to_update_pks.append(addr.pk)
                else:
                    to_create.append(Web3Address(
                        chain=chain,
                        address=normalized_address,
                        normalized_address=normalized_address,
                        is_allowed=True,
                    ))
            if to_update_pks:
                Web3Address.objects.filter(pk__in=to_update_pks).update(is_allowed=True)
            if to_create:
                Web3Address.objects.bulk_create(to_create)

        user_model = get_user_model()
        revoked_users = list(
            user_model.objects.filter(web3_addresses__isnull=False)
            .exclude(web3_addresses__is_allowed=True)
            .distinct()
        )
        if revoked_users:
            now = timezone.now()
            revoked_ids = []
            for user in revoked_users:
                revoked_ids.append(user.pk)
                if not user.has_usable_password():
                    user.password = make_password(None)
            unusable_pw_users = [u for u in revoked_users if not u.has_usable_password()]
            if unusable_pw_users:
                user_model.objects.bulk_update(unusable_pw_users, ["password"])
            AuthToken.objects.filter(
                is_user_bound=True,
                user_id__in=revoked_ids,
            ).filter(
                Q(expires_at__isnull=True) | Q(expires_at__gt=now)
            ).update(expires_at=now)

    return len(seen)


def validate_web3_request_origin(request):
    domain = request.get_host()
    uri = f"{request.scheme}://{domain}"
    origin = request.META.get("HTTP_ORIGIN")
    if origin:
        parsed = urlsplit(origin)
        if parsed.scheme != request.scheme or parsed.netloc != domain:
            raise ValidationError("Cross-origin web3 request rejected")
    return domain, uri


def web3_client_binding(request):
    csrf_secret = request.META.get("CSRF_COOKIE", "")
    session_part = (request.session.session_key or "") if request.user.is_authenticated else ""
    raw = f"{csrf_secret}:{session_part}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def challenge_matches_request(challenge, request, domain):
    if challenge.domain != domain:
        return False
    return constant_time_compare(challenge.client_binding, web3_client_binding(request))


WEB3_CHALLENGE_TTL_SECONDS = 300
WEB3_CHALLENGE_SIGNING_SALT = "users.web3.challenge"
MAX_WEB3_ADDRESS_LENGTH = 128
MAX_WEB3_SIGNATURE_LENGTH = 256
MAX_WEB3_TOKEN_LENGTH = 4096


class ExpiredWeb3ChallengeError(ValidationError):
    pass


@dataclass(frozen=True)
class StatelessWeb3Challenge:
    chain: str
    normalized_address: str
    purpose: str
    domain: str
    uri: str
    client_binding: str
    user_id: int | None
    nonce: str
    issued_at: datetime
    expires_at: datetime
    message: str


def build_challenge_message(chain, address, purpose, nonce, *, domain, uri, issued_at=None, expires_at=None):
    issued_at = issued_at or timezone.now()
    expires_at = expires_at or (issued_at + timedelta(seconds=WEB3_CHALLENGE_TTL_SECONDS))
    return "\n".join([
        "Bugsink web3 authentication",
        f"Domain: {domain}",
        f"URI: {uri}",
        f"Action: {purpose}",
        f"Chain: {chain}",
        f"Address: {address}",
        f"Nonce: {nonce}",
        f"Issued At: {issued_at.isoformat()}",
        f"Expires At: {expires_at.isoformat()}",
    ])


def create_challenge(chain, address, purpose, *, domain, uri, client_binding="", user_id=None):
    chain, normalized_address = normalize_web3_address(chain, address)
    nonce = secrets.token_urlsafe(32)
    issued_at = timezone.now()
    expires_at = issued_at + timedelta(seconds=WEB3_CHALLENGE_TTL_SECONDS)
    message = build_challenge_message(
        chain,
        normalized_address,
        purpose,
        nonce,
        domain=domain,
        uri=uri,
        issued_at=issued_at,
        expires_at=expires_at,
    )
    token = signing.dumps(
        {
            "c": chain,
            "a": normalized_address,
            "p": purpose,
            "d": domain,
            "u": uri,
            "b": client_binding,
            "uid": user_id,
            "n": nonce,
            "iat": issued_at.isoformat(),
            "exp": expires_at.isoformat(),
        },
        salt=WEB3_CHALLENGE_SIGNING_SALT,
    )
    return StatelessWeb3Challenge(
        chain=chain,
        normalized_address=normalized_address,
        purpose=purpose,
        domain=domain,
        uri=uri,
        client_binding=client_binding,
        user_id=user_id,
        nonce=nonce,
        issued_at=issued_at,
        expires_at=expires_at,
        message=message,
    ), token


def load_challenge(token):
    if not isinstance(token, str) or not token or len(token) > MAX_WEB3_TOKEN_LENGTH:
        raise ValidationError("Invalid web3 challenge")
    try:
        payload = signing.loads(
            token,
            salt=WEB3_CHALLENGE_SIGNING_SALT,
            max_age=WEB3_CHALLENGE_TTL_SECONDS,
        )
    except signing.SignatureExpired as e:
        raise ExpiredWeb3ChallengeError("Expired web3 challenge") from e
    except signing.BadSignature as e:
        raise ValidationError("Invalid web3 challenge") from e

    try:
        chain, normalized_address = normalize_web3_address(payload["c"], payload["a"])
        purpose = payload["p"]
        if purpose not in [Web3LoginChallenge.PURPOSE_LOGIN, Web3LoginChallenge.PURPOSE_LINK]:
            raise ValidationError("Invalid web3 challenge")
        domain = str(payload["d"])
        uri = str(payload["u"])
        client_binding = str(payload["b"])
        user_id = payload["uid"]
        nonce = str(payload["n"])
        issued_at = datetime.fromisoformat(payload["iat"])
        expires_at = datetime.fromisoformat(payload["exp"])
    except (KeyError, TypeError, ValueError, ValidationError) as e:
        raise ValidationError("Invalid web3 challenge") from e

    if expires_at < timezone.now():
        raise ExpiredWeb3ChallengeError("Expired web3 challenge")

    message = build_challenge_message(
        chain,
        normalized_address,
        purpose,
        nonce,
        domain=domain,
        uri=uri,
        issued_at=issued_at,
        expires_at=expires_at,
    )
    return StatelessWeb3Challenge(
        chain=chain,
        normalized_address=normalized_address,
        purpose=purpose,
        domain=domain,
        uri=uri,
        client_binding=client_binding,
        user_id=user_id,
        nonce=nonce,
        issued_at=issued_at,
        expires_at=expires_at,
        message=message,
    )


def verify_challenge_signature(challenge, signature):
    if not isinstance(signature, str):
        return False
    signature = signature.strip()
    if not signature or len(signature) > MAX_WEB3_SIGNATURE_LENGTH:
        return False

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
            if len(raw_signature) != 64:
                return False
            VerifyKey(public_key).verify(challenge.message.encode("utf-8"), raw_signature)
            return True
        except (BadSignatureError, ValueError):
            return False

    return False


def web3_only_mode(user_model):
    if get_settings().WEB3_ONLY_AUTH:
        return True
    return user_model.objects.filter(
        is_active=True,
        is_deactivated=False,
        is_superuser=True,
        web3_addresses__is_allowed=True,
    ).exists()


def password_login_allowed(user_model):
    return not web3_only_mode(user_model)


def user_uses_web3(user):
    return user.web3_addresses.filter(is_allowed=True).exists()


def admin_uses_web3(user):
    return user.is_superuser and user_uses_web3(user)


def removable_web3_address_ids(web3_addresses):
    if len(web3_addresses) <= 1:
        return []
    allowed_count = sum(1 for addr in web3_addresses if addr.is_allowed)
    return [
        addr.id
        for addr in web3_addresses
        if not (addr.is_allowed and allowed_count <= 1)
    ]


def can_remove_web3_address(user, address):
    web3_addresses = list(user.web3_addresses.all())
    return address.id in removable_web3_address_ids(web3_addresses)
