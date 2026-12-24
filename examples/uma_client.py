"""UMA 2.0 (CONTRACT.md §20) — the **client** half of the pair.

Run ``examples/uma_resource_server.py`` first; this program talks to it.

The flow, which is the whole reason UMA exists:

1. Ask for the invoice with the user's ordinary token. The resource server
   refuses — but its 403 carries ``WWW-Authenticate: UMA`` naming a ticket and
   an authorization server.
2. **Parse** the challenge. Note what happens next, and what does not: parsing
   performs no exchange (§20.3). The ``as_uri`` in that header is a host the
   *server we just failed against* chose; auto-redeeming would send the user's
   token wherever a 403 pointed.
3. Decide to trust it, then **exchange** the ticket for an RPT.
4. Retry with the RPT.

Step 3 is a decision, not a formality — this example makes it explicitly, by
comparing the nominated ``as_uri`` against the issuer this client already
trusts, and refusing when they differ.

Run: ``python examples/uma_client.py``
"""

from __future__ import annotations

import asyncio
import os

import httpx

from axiam_sdk import AsyncAxiamClient, uma_parse_challenge

BASE_URL = os.environ.get("AXIAM_BASE_URL", "https://localhost:8443")
TENANT = os.environ.get("AXIAM_TENANT_SLUG", "acme")
TENANT_ID = os.environ.get("AXIAM_TENANT_ID", "00000000-0000-0000-0000-000000000000")
CLIENT_ID = os.environ.get("AXIAM_OIDC_CLIENT_ID", "invoices-client")
CLIENT_SECRET = os.environ.get("AXIAM_OIDC_CLIENT_SECRET", "client-secret")

# The resource server printed this id when it registered.
INVOICE_ID = os.environ.get("AXIAM_INVOICE_ID", "00000000-0000-0000-0000-000000000000")
RESOURCE_SERVER = os.environ.get("AXIAM_RESOURCE_SERVER", "http://127.0.0.1:8081")

# The requesting party's own token — what this program would normally send and,
# in step 3, the `claim_token` that names *who* is asking.
USER_TOKEN = os.environ.get("AXIAM_USER_TOKEN", "the-requesting-partys-access-token")


async def main() -> None:
    """Run the four steps against a live resource server."""
    # The exchange is a token-endpoint grant, so this client is confidential.
    client = AsyncAxiamClient(
        base_url=BASE_URL,
        tenant_slug=TENANT,
        client_id=CLIENT_ID,
        client_secret=CLIENT_SECRET,
    )
    url = f"{RESOURCE_SERVER}/invoices/{INVOICE_ID}"

    async with httpx.AsyncClient() as http:
        # ---- 1. The refusal ----
        refused = await http.get(url, headers={"Authorization": f"Bearer {USER_TOKEN}"})
        print(f"first attempt: {refused.status_code}")

        header = refused.headers.get("WWW-Authenticate")
        if header is None:
            # A resource server that refuses without a challenge is telling you
            # it has nothing to offer — there is no ticket to redeem, and
            # retrying the same request would be pointless.
            print("no WWW-Authenticate header: this refusal is not actionable.")
            return

        # ---- 2. Parse, and only parse ----
        challenge = uma_parse_challenge(header)
        if challenge is None or challenge.ticket is None:
            print("the challenge names no ticket; nothing to redeem.")
            return

        # Nothing from the challenge is echoed, and there are two separate
        # reasons for that.
        #
        # The ticket, because §20.6 says so: its 60-second life does not make it
        # harmless — for those 60 seconds it IS the credential that converts into
        # an RPT, so a header in a log line is a live credential in a log line.
        #
        # The realm and as_uri, because they are strings a *remote* server chose.
        # They are not secrets, but echoing attacker-controlled text into a
        # terminal or a log file is its own small hazard (escape sequences, log
        # forging), and an example is the last place to teach the habit. What
        # matters here is the shape of the challenge, not its contents.
        print(
            f"challenge parsed: as_uri present={challenge.as_uri is not None}, ticket present=True"
        )

        # ---- 3. The trust decision ----
        #
        # This is the step §20.3 exists to keep in the caller's hands. The SDK
        # parsed the header and stopped; deciding whether to send the user's
        # token to the host it names is this program's call, and it is a real
        # one — a compromised or merely misconfigured resource server could
        # nominate anything here.
        trusted = (await client.oidc_discover()).issuer
        nominated = challenge.as_uri
        if nominated is not None and nominated.rstrip("/") != trusted.rstrip("/"):
            # Neither side of the comparison is echoed. The nominated value for
            # the reasons above; our own issuer because it is reached through a
            # client constructed with a client secret, and an example that prints
            # values derived from that object is teaching a habit that is fine
            # here and wrong three refactors later. The decision and its outcome
            # are what a reader needs; the values are two lines away in a
            # debugger.
            print("refusing to redeem: the challenge nominates an authorization server")
            print("that is not the issuer this client already trusts.")
            print("this is the auto-exchange §20.3 forbids, and why it forbids it.")
            return
        print("as_uri matches the issuer we already trust; redeeming.")

        # ---- 4. Exchange, then retry ----
        #
        # One request. A ticket is spent whether or not this succeeds (§20.2
        # rule 6), so on failure the next step is a *new* ticket — which means
        # going back to step 1, not resending this one.
        try:
            rpt = await client.uma_exchange_ticket(
                ticket=challenge.ticket, claim_token=USER_TOKEN, tenant_id=TENANT_ID
            )
        except Exception as error:  # noqa: BLE001 - an example, not a library path
            print(f"exchange failed: {error}")
            print("the ticket is spent either way — request a new one by retrying the call.")
            return
        print(f"got an RPT, valid for {rpt.expires_in}s")

        allowed = await http.get(
            url, headers={"Authorization": f"Bearer {rpt.access_token.get_secret_value()}"}
        )
        print(f"second attempt: {allowed.status_code}")
        if allowed.is_success:
            print(f"body: {allowed.text}")


if __name__ == "__main__":
    asyncio.run(main())
