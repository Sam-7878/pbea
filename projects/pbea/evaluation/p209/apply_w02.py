#!/usr/bin/env python3
"""Task 209 W02: manuscript text for the extended model (5.4 EN/KO, supplement
model section and table). Appends before/after to qa/text_changes.md. Run once."""
from __future__ import annotations

import pathlib

HERE = pathlib.Path(__file__).resolve().parent
PAPER = HERE.parents[1] / "papers"
LOG = HERE.parents[1] / "results/209_gemini_review/qa/text_changes.md"

EDITS = [
    ("W02", "shared/sections/security.tex",
     "All \\V{mc.runs.total} outcomes matched the expectations fixed before the run. B3 reached a security failure with an up-to-date client (a counterexample of \\V{mc.B3.sf.trace} states) and evidence naming the wrong policy.",
     "All \\V{mc9.runs.total} outcomes matched the expectations fixed before the run (\\V{mc9.runs.regression} checks of the earlier modes, rerun on the model extended for P-heal-nb, and \\V{mc9.runs.new} new checks). B3 reached a security failure with an up-to-date client (a counterexample of \\V{mc9.B3.sf.trace} states) and evidence naming the wrong policy."),
    ("W02", "shared/sections/security.tex",
     "or receiving only requests whose digest the transition plane rejects anyway. The model is an abstraction; it does not show that the Rust code implements it.",
     "or receiving only requests whose digest the transition plane rejects anyway. That last exception is the drifted transition plane of D7. We therefore added P-heal-nb to the model, with a record of digest-mismatch strikes, and checked two more properties. The first is that no client sending the declared version is ever counted as violating. P and P-heal break it in counterexamples of \\V{mc9.PHEAL.noblame.trace} states, in which the client has moved to the declared version before the worker. P-heal-nb keeps it, together with all safety properties, and never replaces a worker only because a client is behind. The second is convergence without the D7 exception: every slot eventually runs the declared version on all three planes or is out of retries, unless the client itself is behind the declaration. P-heal violates it (the counterexample reloads only one slot's transition plane, as in D7); P-heal-nb satisfies it. The model is an abstraction; it does not show that the Rust code implements it."),
    ("W02", "korean/sections/security.src.tex",
     "\\V{mc.runs.total}개 결과가 모두 실행 전에 정한 기대와 일치했다. B3는 최신 클라이언트에 대해 보안 실패(상태 \\V{mc.B3.sf.trace}개짜리 반례)와 잘못된 정책을 가리키는 증거에 도달했다.",
     "\\V{mc9.runs.total}개 결과가 모두 실행 전에 정한 기대와 일치했다(P-heal-nb를 더한 모델에서 기존 모드를 다시 검사한 \\V{mc9.runs.regression}개와 새 검사 \\V{mc9.runs.new}개). B3는 최신 클라이언트에 대해 보안 실패(상태 \\V{mc9.B3.sf.trace}개짜리 반례)와 잘못된 정책을 가리키는 증거에 도달했다."),
    ("W02", "korean/sections/security.src.tex",
     "전이 평면이 어차피 거부하는 digest의 요청만 받는 상태가 된다. 모델은 추상화이며, Rust 코드가 이를 구현한다는 것을 보이지는 않는다.",
     "전이 평면이 어차피 거부하는 digest의 요청만 받는 상태가 된다. 이 마지막 예외가 바로 D7의 어긋난 전이 평면이다. 그래서 모델에 P-heal-nb와 digest 불일치 strike 기록을 더하고 성질 두 가지를 더 검사했다. 첫째, 선언된 버전을 보내는 클라이언트는 결코 위반으로 세지지 않는다. P와 P-heal은 클라이언트가 worker보다 먼저 선언된 버전으로 옮긴 상태에서 이를 어겼다(상태 \\V{mc9.PHEAL.noblame.trace}개짜리 반례). P-heal-nb는 모든 안전 성질과 함께 이를 지켰고, 클라이언트가 뒤처졌다는 이유만으로 worker를 교체하지 않았다. 둘째, D7 예외 없는 수렴이다. 클라이언트 자신이 선언보다 뒤처진 경우가 아니면, 모든 slot은 결국 세 평면 모두 선언된 버전을 실행하거나 재시도를 다 쓴다. P-heal은 이를 어겼고(반례는 D7처럼 한 slot의 전이 평면만 다시 적재한다), P-heal-nb는 만족했다. 모델은 추상화이며, Rust 코드가 이를 구현한다는 것을 보이지는 않는다."),
    ("W02", "shared/supplement/s_model.tex",
     "The constant \\texttt{MODE} selects B3, P, P-heal, P-plan, or P-plan-heal.",
     "The constant \\texttt{MODE} selects B3, P, P-heal, P-plan, P-plan-heal, or P-heal-nb."),
    ("W02", "shared/supplement/s_model.tex",
     "and whether an effect's evidence identity differed from the planes under the whole-policy or the plan definition (\\texttt{emWhole}, \\texttt{emPlan}).",
     "and whether an effect's evidence identity differed from the planes under the whole-policy or the plan definition (\\texttt{emWhole}, \\texttt{emPlan}). Two more history variables, added for P-heal-nb, record whether a digest-mismatch strike was ever counted against a client that sends the declared version (\\texttt{strikeCurrent}) and whether healing ever started on a slot whose three planes already equal the declaration (\\texttt{needlessHeal}). In P-heal-nb a digest mismatch is not counted, and the supervisor also heals when the digest check fails and the slot's transition version differs from the declared one. The other modes are defined as before."),
    ("W02", "shared/supplement/s_model.tex",
     "The last disjunct is needed because a request whose digest the transition plane rejects never reaches the binding check, so no mismatch is observed.",
     "The last disjunct is needed because a request whose digest the transition plane rejects never reaches the binding check, so no mismatch is observed. For P-heal-nb we also check\n\\[\n\\Diamond\\Box\\,\\forall s:\\ \\mathit{st}_s\\neq\\text{healing}\\ \\land\\ \\bigl((\\mathit{Consistent}(s)\\land t_s=\\mathit{declared})\\lor \\mathit{st}_s=\\text{failed}\\lor \\mathit{client}\\neq \\mathit{declared}\\bigr),\n\\]\nwhich drops that exception and keeps only a client that is behind the declaration, which no action on the server side can repair. The eleven earlier checks were rerun on the extended module. Their outcomes are unchanged; the state counts grew because of the two added variables."),
    ("W02", "shared/supplement/s_model.tex",
     "a row is good when the two outcomes agree, including expected violations by the unbound mode.}\\label{tab:model-check}\n\\centering\\input{\\EvidenceDir/model_check.tex}",
     "a row is good when the two outcomes agree, including expected violations by the unbound mode. The upper part repeats the earlier checks on the extended model; the lower part adds the checks for P-heal-nb.}\\label{tab:model-check}\n\\centering\\input{\\EvidenceDir/model_check_209.tex}"),
]


def main():
    out = ["", "# Task 209 W02 — model-checking text (before → after)", ""]
    for item, rel, old, new in EDITS:
        p = PAPER / rel
        s = p.read_text()
        n = s.count(old)
        if n != 1:
            raise SystemExit(f"{item} {rel}: expected one match, found {n}")
        p.write_text(s.replace(old, new))
        out += [f"## {item} — `papers/{rel}`", "", "Before:", "", "```tex", old.rstrip(), "```", "", "After:", "", "```tex", new.rstrip(), "```", ""]
    LOG.write_text(LOG.read_text().rstrip("\n") + "\n" + "\n".join(out))
    print(f"{len(EDITS)} edits applied")


if __name__ == "__main__":
    main()
