"""Archive accounting for ordinary registered workers."""

from pathlib import Path
import sys
import unittest


sys.path.append(str(Path(__file__).resolve().parents[1] / "scripts"))

from cwo_core.supervision.registered_pool_rollout import assess_usage, choose_usage  # noqa: E402


_THREAD = "worker-thread"
_TURN = "worker-turn"
_FOREIGN_TURN = "different-turn"


def _tokens(input_tokens, output_tokens, cached_input=0):
    return {"input_tokens": input_tokens, "cached_input_tokens": cached_input, "output_tokens": output_tokens,
            "reasoning_output_tokens": 0, "total_tokens": input_tokens + output_tokens}


def _event(kind, *, turn_id=_TURN, **payload):
    return {"type": "event_msg", "payload": {"type": kind, "turn_id": turn_id, **payload}}


def _counter(tokens, *, turn_id=_TURN):
    return _event("token_count", turn_id=turn_id, info={"total_token_usage": tokens})


def _provider(response_id, total, *, usage, turn_id=_TURN):
    return {"type": "token_usage_record", "payload": {"thread_id": _THREAD, "session_id": _THREAD,
            "turn_id": turn_id, "root_turn_id": turn_id, "response_id": response_id,
            "usage": usage, "turn_token_usage": total, "thread_token_usage": total}}


def _stock_archive(*, first_cached=1, first_input=8, earlier_rows=()):
    final_answer = {"type": "response_item", "payload": {"type": "message", "role": "assistant",
                    "phase": "final_answer", "content": [{"type": "output_text", "text": "Done"}],
                    "internal_chat_message_metadata_passthrough": {"turn_id": _TURN}}}
    final_usage = _tokens(3, 1, 2)
    final_total = _tokens(13, 5, 3)
    return [_event("task_started"), _counter(_tokens(first_input, 3, first_cached)), *earlier_rows,
            _counter(_tokens(10, 4, 1)), final_answer, _provider("final-response", final_total, usage=final_usage),
            _event("token_count", info={"last_token_usage": final_usage, "total_token_usage": final_total}),
            _event("task_complete", last_agent_message="Done")]


class RegisteredPoolRolloutTests(unittest.TestCase):
    def test_archive_component_regression_cannot_recover_to_exact_usage(self):
        usage = choose_usage(_stock_archive(first_cached=2), _THREAD, _TURN, "completed", None)
        self.assertEqual((usage["state"], usage["tokens"]["total"], usage["reason"]),
                         ("incomplete", 18, "cumulative-counter-regressed"))

    def test_archive_total_regression_keeps_the_strongest_lower_bound(self):
        wire_tokens = {"input": 14, "cached_input": 3, "output": 5, "reasoning": 0, "total": 19}
        rows = _stock_archive(first_input=12)
        usage = choose_usage(rows, _THREAD, _TURN, "completed", wire_tokens)
        self.assertEqual(usage, {"state": "incomplete", "tokens": wire_tokens, "reason": "cumulative-counter-regressed"})
        refused = choose_usage(rows, _THREAD, _TURN, "completed", wire_tokens, incomplete_reason="partial-rollout-tail")
        self.assertEqual(refused, {**usage, "reason": "partial-rollout-tail"})

    def test_repeated_response_cannot_inflate_the_worker_lower_bound(self):
        usage = _tokens(10, 4, 2)
        doubled = _tokens(20, 8, 4)
        tripled = _tokens(30, 12, 6)
        wire_tokens = {"input": 11, "cached_input": 2, "output": 4, "reasoning": 0, "total": 15}
        for response_id, wire, bound in (("first", wire_tokens, 14), ("first", None, 14), ("second", wire_tokens, 42)):
            with self.subTest(response_id=response_id, wire=wire):
                rows = [_provider("first", usage, usage=usage), _provider(response_id, doubled, usage=usage),
                        _provider("third", tripled, usage=usage)]
                observed = choose_usage(rows, _THREAD, _TURN, "interrupted", wire)
                self.assertEqual((observed["state"], observed["tokens"]["total"], observed["reason"]),
                                 ("incomplete", bound, "terminal-counter-unobserved"))

    def test_stock_repeated_response_drops_archived_and_wire_copies_of_the_increment(self):
        first, doubled = _tokens(10, 4, 2), _tokens(20, 8, 4)
        rows = [_event("task_started"), _provider("same-response", first, usage=first), _counter(first),
                _provider("same-response", doubled, usage=first), _counter(doubled), _event("turn_aborted")]
        wire_tokens = {"input": 20, "cached_input": 4, "output": 8, "reasoning": 0, "total": 28}
        first_tokens = {"input": 10, "cached_input": 2, "output": 4, "reasoning": 0, "total": 14}
        for wire in (None, wire_tokens):
            with self.subTest(wire=wire):
                observed = choose_usage(rows, _THREAD, _TURN, "interrupted", wire)
                self.assertEqual(observed, {"state": "incomplete", "tokens": first_tokens,
                                            "reason": "terminal-counter-unobserved"})
                partial = choose_usage(rows, _THREAD, _TURN, "interrupted", wire,
                                       incomplete_reason="partial-rollout-tail")
                self.assertEqual(partial, {**observed, "reason": "partial-rollout-tail"})

    def test_malformed_scoped_repeat_cannot_confirm_a_doubled_terminal_counter(self):
        first, doubled = _tokens(10, 4, 2), _tokens(20, 8, 4)
        wire = {"input": 20, "cached_input": 4, "output": 8, "reasoning": 0, "total": 28}
        bound = {"input": 10, "cached_input": 2, "output": 4, "reasoning": 0, "total": 14}
        for alias in ("responseId", "turnId"):
            with self.subTest(alias=alias):
                replay = _provider("same-response", doubled, usage=first)
                if alias == "responseId":
                    replay["payload"][alias] = replay["payload"].pop("response_id")
                else:
                    replay["payload"][alias] = _FOREIGN_TURN
                rows = [_provider("same-response", first, usage=first), replay,
                        _event("turn_aborted", info={"total_token_usage": doubled})]
                for reason in (None, "hard-stop"):
                    with self.subTest(reason=reason):
                        observed = choose_usage(rows, _THREAD, _TURN, "interrupted", wire, incomplete_reason=reason)
                        self.assertEqual(observed, {"state": "incomplete", "tokens": bound,
                                                    "reason": reason or "terminal-counter-unobserved"})

    def test_replaced_scope_alias_on_repeat_preserves_only_verified_usage(self):
        first, doubled = _tokens(10, 4, 2), _tokens(20, 8, 4)
        bound = {"input": 10, "cached_input": 2, "output": 4, "reasoning": 0, "total": 14}
        wire = {"input": 20, "cached_input": 4, "output": 8, "reasoning": 0, "total": 28}
        thread_alias = ("thread_id", "threadId")
        turn_alias = ("turn_id", "turnId")
        response_alias = ("response_id", "responseId")
        for aliases in ((turn_alias,), (thread_alias,), (thread_alias, turn_alias, response_alias)):
            with self.subTest(aliases=aliases):
                replay = _provider("same-response", doubled, usage=first)
                for canonical, alias in aliases:
                    replay["payload"][alias] = replay["payload"].pop(canonical)
                rows = [_event("task_started"), _provider("same-response", first, usage=first), _counter(first),
                        replay, _counter(doubled), _event("turn_aborted", info={"total_token_usage": doubled})]
                for wire_counter in (None, wire):
                    for reason in (None, "hard-stop"):
                        with self.subTest(wire=wire_counter, reason=reason):
                            observed, repeated = assess_usage(rows, _THREAD, _TURN, "interrupted", wire_counter,
                                                              incomplete_reason=reason)
                            expected = {"state": "incomplete", "tokens": bound,
                                        "reason": reason or "terminal-counter-unobserved"}
                            self.assertEqual((observed, repeated), (expected, True))

    def test_ambiguous_record_cannot_supply_usage_or_establish_response_identity(self):
        first, doubled = _tokens(10, 4, 2), _tokens(20, 8, 4)
        bound = {"input": 10, "cached_input": 2, "output": 4, "reasoning": 0, "total": 14}
        ambiguous = _provider("same-response", doubled, usage=first)
        ambiguous["payload"]["turnId"] = ambiguous["payload"].pop("turn_id")
        for rows in ([ambiguous], [ambiguous, _provider("same-response", first, usage=first)]):
            with self.subTest(canonical_record=len(rows) == 2):
                observed, repeated = assess_usage(rows, _THREAD, _TURN, "interrupted", None)
                self.assertFalse(repeated)
                self.assertEqual(observed["tokens"], bound if len(rows) == 2 else None)

    def test_foreign_scope_alias_on_repeat_preserves_exact_usage(self):
        first, doubled = _tokens(10, 4, 2), _tokens(20, 8, 4)
        bound = {"input": 10, "cached_input": 2, "output": 4, "reasoning": 0, "total": 14}
        for canonical, alias, foreign in (("thread_id", "threadId", "different-thread"),
                                          ("turn_id", "turnId", _FOREIGN_TURN)):
            with self.subTest(alias=alias):
                replay = _provider("same-response", doubled, usage=first)
                del replay["payload"][canonical]
                replay["payload"][alias] = foreign
                rows = [_provider("same-response", first, usage=first), replay,
                        _event("turn_aborted", info={"total_token_usage": first})]
                observed, repeated = assess_usage(rows, _THREAD, _TURN, "interrupted", None)
                self.assertFalse(repeated)
                self.assertEqual(observed, {"state": "complete", "tokens": bound, "reason": None})

    def test_repeated_response_preserves_the_earlier_provider_bound_through_direct_terminal(self):
        first = _tokens(10, 4, 2)
        doubled = _tokens(20, 8, 4)
        tripled = _tokens(30, 12, 6)
        rows = [_provider("first", first, usage=first), _provider("second", doubled, usage=first),
                _provider("second", tripled, usage=first)]
        observed = choose_usage(rows, _THREAD, _TURN, "interrupted", None)
        self.assertEqual((observed["state"], observed["tokens"]["total"]), ("incomplete", 28))
        rows.append(_event("turn_aborted", info={"total_token_usage": _tokens(21, 9, 4)}))
        observed = choose_usage(rows, _THREAD, _TURN, "interrupted", None)
        self.assertEqual((observed["state"], observed["tokens"]["total"]), ("incomplete", 28))
        control = choose_usage([*rows[:2], rows[-1]], _THREAD, _TURN, "interrupted", None)
        self.assertEqual((control["state"], control["tokens"]["total"]), ("complete", 30))
        later_repeat = choose_usage([*rows[:2], rows[-1], rows[2]], _THREAD, _TURN, "interrupted", None)
        self.assertEqual((later_repeat["state"], later_repeat["tokens"]["total"]), ("incomplete", 30))

    def test_repeated_response_cannot_corroborate_the_stock_terminal_counter(self):
        earlier = _tokens(8, 3, 1)
        cases = {
            "repeated final response": ("incomplete", 14, (_provider("final-response", earlier, usage=earlier),)),
            "earlier repeated response": ("incomplete", 11, (_provider("earlier", earlier, usage=earlier),) * 2),
            "distinct response": ("complete", 18, (_provider("earlier", earlier, usage=earlier),)),
            "another turn": ("complete", 18, (_provider("final-response", earlier, usage=earlier, turn_id=_FOREIGN_TURN),)),
        }
        for case, (state, total, earlier_rows) in cases.items():
            with self.subTest(case=case):
                observed = choose_usage(_stock_archive(earlier_rows=earlier_rows), _THREAD, _TURN, "completed", None)
                self.assertEqual((observed["state"], observed["tokens"]["total"]), (state, total))

        later_duplicate = _provider("final-response", _tokens(16, 6, 5), usage=_tokens(3, 1, 2))
        observed = choose_usage([*_stock_archive(), later_duplicate], _THREAD, _TURN, "completed", None)
        self.assertEqual((observed["state"], observed["tokens"]["total"]), ("incomplete", 18))

    def test_original_provider_totals_cannot_regress_and_recover_to_exact_usage(self):
        cases = {"component": _tokens(9, 4, 2), "total": _tokens(12, 4, 1)}
        for kind, first_provider_total in cases.items():
            with self.subTest(kind=kind):
                rows = _stock_archive(earlier_rows=(
                    _provider("earlier-response", first_provider_total, usage=_tokens(1, 1)),
                    _provider("later-response", _tokens(10, 4, 1), usage=_tokens(1, 1)),
                ))
                usage = choose_usage(rows, _THREAD, _TURN, "completed", None)
                self.assertEqual((usage["state"], usage["tokens"]["total"], usage["reason"]),
                                 ("incomplete", 18, "cumulative-counter-regressed"))

    def test_monotonic_original_counters_allow_exact_usage_with_different_turn_rows(self):
        earlier = _tokens(8, 3, 1)
        foreign = _tokens(30, 10, 6)
        rows = _stock_archive(earlier_rows=(
            _provider("earlier-response", earlier, usage=earlier),
            _provider("foreign-response", foreign, usage=foreign, turn_id=_FOREIGN_TURN),
            _counter(foreign, turn_id=_FOREIGN_TURN),
            _provider("later-response", _tokens(10, 4, 1), usage=_tokens(2, 1)),
        ))
        usage = choose_usage(rows, _THREAD, _TURN, "completed", None)
        self.assertEqual((usage["state"], usage["tokens"]["total"], usage["reason"]), ("complete", 18, None))
