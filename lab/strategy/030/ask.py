# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Egor Khaklin and the Polaris contributors
"""lab/strategy/030/ask.py -- a picture asked for in a request of its own.

Two requests to one person, both made and judged by polaris-oid4vp, unchanged:

1. the facts the checker needs;
2. the same facts with the picture.

A person who says no to the second, or never answers it, keeps the first answer. When the second is
accepted, the facts and the picture are both read from it and the first answer is dropped, so a
borrower cannot pair the owner's facts with a face of their own.

    check = sd_jwt_check(verifier, facts=[["age_equal_or_over", "18"]])
    session, request = check.ask_facts()      # show it, then answer each posted form with check.receive
    session, request = check.ask_picture()
    check.result()                            # Result(facts, picture, words)

A Check belongs to one person, has its verifiers to itself and is used from one thread. It keeps the
last accepted facts and picture in memory for as long as the object lives. Its verifiers are built
with `redirect=False`; otherwise each would keep every accepted answer too, for a `response_code` that
nobody here redeems.
"""
from typing import NamedTuple, Optional

import draw
from polaris_oid4vp.verifier import claim_query, disclosed_at

WAITING = "picture asked for"


class Result(NamedTuple):
    """What a checker may show: `facts` by path; `picture`, a JPEG `draw` made, or None; and `words`
    in its place, None when there is a picture or none was asked for."""
    facts: dict
    picture: Optional[bytes]
    words: Optional[str]


def sd_jwt_check(verifier, facts, picture=("picture",)):
    """Both requests from one dc+sd-jwt verifier, each with claims of its own."""
    return Check((verifier, {"claims": list(facts)}), (verifier, {"claims": [*facts, picture]}),
                 facts, picture, draw.from_sd_jwt)


def mdoc_check(make_verifier, facts, picture):
    """`new_request` takes no claims for an mso_mdoc, so `make_verifier(claims)` is called twice:
    one verifier for each request."""
    return Check((make_verifier(list(facts)), {}), (make_verifier([*facts, picture]), {}),
                 facts, picture, draw.from_mdoc)


class Check:

    def __init__(self, facts_request, picture_request, facts, picture, read):
        if facts_request[0].redirect or picture_request[0].redirect:
            raise ValueError("a verifier here is built with redirect=False, so that it keeps no answer")
        asked = [claim_query(claim) for claim in (*facts, picture)]
        if any(values is not None for _, values in asked):
            # The verifier would refuse an answer with another value, and `receive` would read a
            # minor's own copy as a refusal that leaves the owner's fact standing.
            raise ValueError("a claim is asked for here without the values it must have")
        self._facts_request, self._picture_request = facts_request, picture_request
        *self._fact_paths, self._picture_path = [path for path, _ in asked]
        self._read = read
        self._verifier = self._state = self._facts = self._shown = None
        self._picture_asked = self._said_no = False

    def ask_facts(self):
        self._facts = None
        return self._ask(self._facts_request, picture_asked=False)

    def ask_picture(self):
        if self._facts is None:
            raise ValueError("the picture is asked for after the facts are answered")
        return self._ask(self._picture_request, picture_asked=True)

    def _ask(self, request, picture_asked):
        self.end()
        verifier, claims = request
        session, signed = verifier.new_request(**claims)
        self._verifier, self._state = verifier, session.state
        self._shown, self._said_no, self._picture_asked = None, False, picture_asked
        return session, signed

    def receive(self, form):
        """Hand a posted form to the verifier. Returns the HTTP status and the JSON body the wallet is
        answered with. The verdict stays here: it says why there is no picture."""
        status, body, verdict = self._verifier.handle_direct_post(form)
        if self._verifier.attributed_request() != self._state:
            return status, body
        if status == 200 and verdict.authentic:
            # Always the facts of the answer just accepted, never an earlier one's.
            self._facts = {path: disclosed_at(verdict.claims, path)[1] for path in self._fact_paths}
            if self._picture_asked:
                self._shown = draw.picture(disclosed_at(verdict.claims, self._picture_path)[1], self._read)
        elif verdict.code in ("wallet_error", "claims"):
            # The wallet's error, which anyone who saw the request can send, or a verified answer that
            # left out a claim or showed one nobody asked for. Neither closes the request at the
            # verifier, and an answer that has the picture may still follow.
            self._said_no = True
        return status, body

    def end(self):
        """Stop waiting. An answer that arrives later is refused by the verifier."""
        if self._state is not None:
            self._verifier.close_request(self._state)

    def _waiting(self):
        # Silence counts as declining: a request that ended unanswered is waited for no longer.
        return not self._said_no and self._verifier.is_outstanding(self._state)

    def result(self):
        """None until the facts are answered."""
        if self._facts is None:
            return None
        if self._shown is not None:
            return Result(self._facts, *self._shown)
        if not self._picture_asked:
            return Result(self._facts, None, None)
        return Result(self._facts, None, WAITING if self._waiting() else draw.NO_PICTURE)
