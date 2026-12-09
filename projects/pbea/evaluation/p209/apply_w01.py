#!/usr/bin/env python3
"""Task 209 W01: apply the manuscript text fixes (EN shared sources and Korean
sources) and log every change, before and after, to qa/text_changes.md.
Each edit must match exactly once; the script stops otherwise. Run once.

usage: apply_w01.py
"""
from __future__ import annotations

import pathlib

HERE = pathlib.Path(__file__).resolve().parent
PAPER = HERE.parents[1] / "papers"
LOG = HERE.parents[1] / "results/209_gemini_review/qa/text_changes.md"

ALG_OLD = r"""\If{$h_q\neq h_{P_I}$} \Return Reject(digest mismatch) (counted) \EndIf
\If{bound \textbf{and} ($h_{P_I}\neq h_{P_R}$ \textbf{or} $h_{P_I}\neq h_e$)}
  \State \Return Reject(identity mismatch: planes) \Comment{not counted; $D,T$ unchanged}
\EndIf
\State authorize operation, actor, and required context under $P_I$; else Reject (counted)
\State $D_b\gets\operatorname{Snapshot}(D)$;\quad $D^*\gets\operatorname{PrepareCandidate}(D_b,q)$
\If{preparation or reconciliation fails} \Return Abort \EndIf
\If{$\neg I(D_b,D^*,u,c)$} \Return Reject(invariant) \EndIf
\State $D\gets\operatorname{Install}(D^*)$; perform external effects under the kernel plan of $P_R$
"""
ALG_NEW = r"""\If{$h_q\neq h_{P_I}$}
  \State \Return Reject(digest mismatch) \Comment{counted, except in P-heal-nb}
\EndIf
\If{bound \textbf{and} ($h_{P_I}\neq h_{P_R}$ \textbf{or} $h_{P_I}\neq h_e$)}
  \State \Return Reject(identity mismatch: planes) \Comment{not counted; $D,T$ unchanged}
\EndIf
\State authorize operation, actor, context, and a send's endpoint under $P_I$; else Reject (counted)
\If{$q$ is a file, network, or helper operation} \Comment{no candidate}
  \State perform the effect under the kernel plan of $P_R$; if the kernel denies it, \Return Abort
\Else \Comment{domain operation}
  \State $D_b\gets\operatorname{Snapshot}(D)$;\quad $D^*\gets\operatorname{PrepareCandidate}(D_b,q)$
  \If{preparation or reconciliation fails} \Return Abort \EndIf
  \If{$\neg I(D_b,D^*,u,c)$} \Return Reject(invariant) \EndIf
  \State $D\gets\operatorname{Install}(D^*)$
\EndIf
"""

EDITS = [
    # W01.1 research questions
    ("W01.1", "shared/sections/introduction.tex", "We ask four research questions.", "We ask five research questions."),
    ("W01.1", "korean/sections/introduction.tex", "연구 질문은 네 가지이다.", "연구 질문은 다섯 가지이다."),
    # W01.2 Algorithm 1 (the Korean edition takes the English float)
    ("W01.2", "shared/sections/design.tex", ALG_OLD, ALG_NEW),
    # W01.2 what is not undone (related work and 9.6)
    ("W01.2", "shared/sections/related.tex",
     "PBEA's candidate state is only a separate copy in memory, not a system transaction: a permitted network send made before a later abort stays visible, as our earlier evaluation observed.",
     "PBEA's candidate state is only a separate copy in memory, not a system transaction, and file and network operations have no candidate at all: they run directly under the runtime plan (Algorithm~\\ref{alg:execution}). A send that has happened is therefore not undone when a later step of the same task aborts. A probe in the archived corpus of the earlier worker showed this in every repetition: the receiver kept a permitted send although the domain change prepared after it was aborted. Domains that must undo external effects would need an outbox or a saga around PBEA, which we did not evaluate."),
    ("W01.2", "korean/sections/related.src.tex",
     "PBEA의 후보 상태는 메모리 안의 별도 복사본일 뿐 시스템 트랜잭션이 아니다. 나중에 abort되더라도 그 전에 허용된 네트워크 전송은 이미 보인 상태로 남으며, 이전 평가에서 이를 직접 관측했다.",
     "PBEA의 후보 상태는 메모리 안의 별도 복사본일 뿐 시스템 트랜잭션이 아니다. 게다가 파일과 네트워크 연산에는 후보가 아예 없고, 런타임 계획 아래에서 바로 실행된다(알고리즘~\\ref{alg:execution}). 그래서 이미 일어난 전송은 같은 작업의 뒤 단계가 abort되어도 되돌려지지 않는다. 이전 worker의 보관 corpus에 있는 probe가 매 반복에서 이를 보여 주었다. 허용된 전송 뒤에 준비한 도메인 변경이 abort되었지만, 수신기는 그 전송을 그대로 가지고 있었다. 외부 효과를 되돌려야 하는 도메인이라면 PBEA 둘레에 outbox나 saga를 두어야 하며, 이것은 평가하지 않았다."),
    ("W01.2", "shared/sections/discussion.tex",
     "The candidate is not a system transaction: permitted external effects made before a later abort are not undone, and file descriptors opened before confinement keep their access, as the archived results showed.",
     "The candidate is not a system transaction. File and network effects run without a candidate, so an effect that has happened is not undone if a later step of the same task aborts (Section~\\ref{sec:related}); and file descriptors opened before confinement keep their access, as the archived corpus showed."),
    ("W01.2", "korean/sections/discussion.src.tex",
     "후보는 시스템 트랜잭션이 아니다. 나중에 abort되더라도 그 전에 일어난 허용된 외부 효과는 되돌려지지 않으며, confinement 전에 연 파일 디스크립터는 접근 권한을 유지한다. 보관된 결과가 이를 보여 주었다.",
     "후보는 시스템 트랜잭션이 아니다. 파일과 네트워크 효과는 후보 없이 실행되므로, 이미 일어난 효과는 같은 작업의 뒤 단계가 abort되어도 되돌려지지 않는다(\\ref{sec:related}절). 또 confinement 전에 연 파일 디스크립터는 접근 권한을 유지한다. 보관 corpus가 이를 보여 주었다."),
    # W01.3 mapper and self-test
    ("W01.3", "shared/sections/model.tex",
     "The mapper is small and is checked against the running kernel by a self-test; if it is faulty, the kernel may enforce rules other than the ones its identity claims, which one test case (C1) shows deliberately.",
     "The mapper is small: \\V{map9.loc.translation} lines of Rust translate a runtime policy into kernel rules, and \\V{map9.loc.install} lines including the calls that install them (non-blank, non-comment lines without tests). A self-test installs a fixed test policy and checks that each kind of rule takes effect on the running kernel. It does not check whether the plan derived from a deployed policy is wider than the declaration, so a faulty mapper may make the kernel enforce rules other than the ones its identity claims; one test case (C1) shows this deliberately."),
    ("W01.3", "korean/sections/model.src.tex",
     "mapper는 작고 실행 중인 커널에서 자가 시험으로 확인한다. mapper에 결함이 있으면 커널이 identity가 말하는 것과 다른 규칙을 집행할 수 있으며, 시험 사례 C1이 이를 일부러 보여 준다.",
     "mapper는 작다. 런타임 정책을 커널 규칙으로 바꾸는 Rust 코드는 \\V{map9.loc.translation}줄이고, 규칙을 설치하는 호출까지 합하면 \\V{map9.loc.install}줄이다(빈 줄, 주석, 테스트 제외). 자가 시험은 고정된 시험 정책을 설치하고, 실행 중인 커널에서 규칙 종류마다 효과가 나는지 확인한다. 배포된 정책에서 만든 계획이 선언보다 넓은지는 확인하지 않는다. 그래서 mapper에 결함이 있으면 커널이 identity가 말하는 것과 다른 규칙을 집행할 수 있으며, 시험 사례 C1이 이를 일부러 보여 준다."),
    ("W01.3", "shared/sections/implementation.tex",
     "A self-test in a child process checks each kind of rule against the running kernel.",
     "A self-test in a child process installs a fixed test policy and checks that each kind of rule takes effect on the running kernel; it does not test the plans of deployed policies."),
    ("W01.3", "korean/sections/implementation.tex",
     "자식 프로세스의 자가 시험이 실행 중인 커널에서 각 규칙을 확인한다.",
     "자식 프로세스의 자가 시험은 고정된 시험 정책을 설치하고, 실행 중인 커널에서 규칙 종류마다 효과가 나는지 확인한다. 배포된 정책의 계획은 시험하지 않는다."),
    ("W01.3", "shared/sections/discussion.tex",
     "A compromised kernel, a malicious administrator, and arbitrary malware are out of scope.",
     "A check that derives the plan again from the normalized policy, independently of the mapper, and compares it with the installed plan would narrow the trust in the mapper; we leave it to future work. A compromised kernel, a malicious administrator, and arbitrary malware are out of scope."),
    ("W01.3", "korean/sections/discussion.src.tex",
     "침해된 커널, 악의적인 관리자, 임의의 악성 코드는 범위 밖이다.",
     "정규화된 정책에서 mapper와 따로 계획을 다시 만들어 설치된 계획과 비교하는 검사가 있으면 mapper에 대한 신뢰를 줄일 수 있다. 이는 향후 과제로 남긴다. 침해된 커널, 악의적인 관리자, 임의의 악성 코드는 범위 밖이다."),
    # W01.4 wrong-digest flood (9.5) and seccomp deny-list
    ("W01.4", "shared/sections/discussion.tex",
     "such requests never run (S8), and they cause a replacement only if the worker itself is off the declaration.",
     "such requests never run (S8), and they cause a replacement only if the worker itself is off the declaration. That load is one evidence record per rejected request and, in the supervisor, one comparison of the record's transition identity with the declaration. A per-actor rate limit would bound it; we did not evaluate one."),
    ("W01.4", "korean/sections/discussion.src.tex",
     "그런 요청은 실행되지 않고(S8), worker 자체가 선언에서 벗어난 경우에만 교체를 일으킨다.",
     "그런 요청은 실행되지 않고(S8), worker 자체가 선언에서 벗어난 경우에만 교체를 일으킨다. 그 부하는 거부된 요청마다 증거 레코드 하나와, supervisor에서 레코드의 전이 identity를 선언과 한 번 비교하는 일이다. 행위자별 속도 제한이 이를 제한할 수 있겠지만, 평가하지 않았다."),
    ("W01.4", "shared/sections/implementation.tex",
     "Linux enforces TCP ports in the kernel but allows system calls outside the modeled classes, and a pledge violation ends the process whereas Landlock and seccomp return an error (Supplementary Table~\\Sref{tab:mapping}).",
     "Linux enforces TCP ports in the kernel but allows system calls outside the modeled classes, and a pledge violation ends the process whereas Landlock and seccomp return an error (Supplementary Table~\\Sref{tab:mapping}). The Linux filter is a class-based deny-list chosen to mirror OpenBSD's promise classes; we did not evaluate combining it with an allowlist derived from binary analysis, such as sysfilter~\\cite{demarinis2020sysfilter}."),
    ("W01.4", "korean/sections/implementation.tex",
     "또 pledge 위반은 프로세스를 끝내지만 Landlock과 seccomp는 오류를 돌려준다(부록 표~\\Sref{tab:mapping}).",
     "또 pledge 위반은 프로세스를 끝내지만 Landlock과 seccomp는 오류를 돌려준다(부록 표~\\Sref{tab:mapping}). Linux 필터는 OpenBSD의 promise 클래스에 맞춘 클래스 단위 deny-list이다. sysfilter~\\cite{demarinis2020sysfilter}처럼 바이너리 분석으로 만든 allowlist와 함께 쓰는 방식은 평가하지 않았다."),
    # W01.5 Table 9 caption (floats stay English in the Korean edition)
    ("W01.5", "shared/sections/results_blame.tex",
     "quarantines are split by cause (deployment / outdated client).}\\label{tab:blame}",
     "quarantines are split by cause (deployment / outdated client). Quarantines by B7's own rule, which counts rejections per actor, are not in this column: B7 quarantined \\texttt{agent} in every D1, D3b, and D5 trial.}\\label{tab:blame}"),
]


def main():
    out = ["# Task 209 W01 — text changes (before → after)", "",
           "Generated by `evaluation/p209/apply_w01.py`. Floats (Algorithm 1, table captions) are shared by the Korean edition.", ""]
    for item, rel, old, new in EDITS:
        p = PAPER / rel
        s = p.read_text()
        n = s.count(old)
        if n != 1:
            raise SystemExit(f"{item} {rel}: expected one match, found {n}")
        p.write_text(s.replace(old, new))
        out += [f"## {item} — `papers/{rel}`", "", "Before:", "", "```tex", old.rstrip(), "```", "", "After:", "", "```tex", new.rstrip(), "```", ""]
    LOG.parent.mkdir(parents=True, exist_ok=True)
    LOG.write_text("\n".join(out))
    print(f"{len(EDITS)} edits applied; log: {LOG}")


if __name__ == "__main__":
    main()
