import argparse
import base64
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate the secure-channel signing key pair")
    parser.add_argument("--env-file", type=Path, default=Path(".env"))
    env_file = parser.parse_args().env_file
    if not env_file.is_file():
        raise SystemExit(f"{env_file} does not exist; copy .env.example to it first")

    private_key = ec.generate_private_key(ec.SECP256R1())
    private_bytes = private_key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    public_bytes = private_key.public_key().public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    )
    values = {
        "CHANNEL_SIGNING_PRIVATE_KEY": base64.b64encode(private_bytes).decode("ascii"),
        "CHANNEL_SERVER_PUBLIC_KEY": base64.b64encode(public_bytes).decode("ascii"),
    }
    lines = env_file.read_text().splitlines()
    updated: set[str] = set()
    for index, line in enumerate(lines):
        key, separator, _ = line.partition("=")
        if separator and key in values:
            lines[index] = f"{key}={values[key]}"
            updated.add(key)
    for key, value in values.items():
        if key not in updated:
            lines.append(f"{key}={value}")
    env_file.write_text("\n".join(lines) + "\n")
    env_file.chmod(0o600)
    print(f"Generated channel signing keys in {env_file}")


if __name__ == "__main__":
    main()
