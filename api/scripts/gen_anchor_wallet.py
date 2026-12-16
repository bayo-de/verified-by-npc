#!/usr/bin/env python3
"""Generate the NPC OWNER wallet for Base anchoring (operator tool).

This is the fresh wallet Bayo's architecture assigns as OWNER: it
submits and relays every anchor transaction, and it alone can
authorize, revoke, or rotate the batch signer (Bayo's legacy
MetaMask wallet, whose key never comes near the server).

Run this ONCE, in the same sitting where the Lambda environment is
edited: paste the printed private key into the npc-verify-api
Lambda environment variable NPC_ANCHOR_PRIVATE_KEY, set
NPC_ANCHOR_ENABLED=1, and fund the printed address with a small
ETH float on Base (about $10 to $25 covers tens of thousands of
anchor transactions at the fees observed in October 2026).

Custody and recovery rules this tool is built around:
- the key is printed to this terminal exactly once and is NEVER
  written to any file, here or anywhere else;
- that printout IS the wallet's recovery material: in the same
  sitting, Bayo takes it into his own custody through his secure
  channel (his password manager or equivalent). After that sitting
  the key exists in exactly two places: the Lambda environment and
  Bayo's custody;
- if the terminal output is lost before the key is pasted into the
  Lambda environment and into Bayo's custody, the wallet is gone:
  discard the address, run this again, and fund only the new
  address;
- never fund an address whose key you have not placed first.

Stdlib only, like the API it serves. Uses the API's own ethkeys
primitives, so the address printed is the address the API derives.
"""
import os
import secrets
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)

from npc_verify.ethkeys import _N, address_from_private_key  # noqa: E402


def main() -> int:
    while True:
        candidate = int.from_bytes(secrets.token_bytes(32), "big")
        if 1 <= candidate < _N:
            break
    address = address_from_private_key(candidate)
    print("NPC OWNER wallet for Base anchoring")
    print("(submits every anchor transaction; sole signer-rotation")
    print("authority; the batch signer is Bayo's legacy wallet,")
    print("configured separately and never held by the server)")
    print()
    print("  Address (public, fund this):  %s" % address)
    print("  Private key (secret, shown once):")
    print("    0x%064x" % candidate)
    print()
    print("Next steps, in order:")
    print("  1. In the AWS Lambda console for npc-verify-api, set the")
    print("     environment variable NPC_ANCHOR_PRIVATE_KEY to the")
    print("     private key above and NPC_ANCHOR_ENABLED to 1, then")
    print("     deploy the API bundle that carries npc_verify.anchor.")
    print("  2. In this same sitting, take the private key into your")
    print("     own custody (password manager or equivalent): it is")
    print("     this wallet's only recovery material.")
    print("  3. Confirm GET /v1/internal/anchor/status (issuer key)")
    print("     reports this same owner address.")
    print("  4. Only then fund the address on Base.")
    print()
    print("The key above exists nowhere else. If it is lost before")
    print("steps 1 and 2, discard this address and run this tool")
    print("again.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
