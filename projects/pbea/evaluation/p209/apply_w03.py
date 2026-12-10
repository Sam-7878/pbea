#!/usr/bin/env python3
"""Task 209 W03 (+ D21 scope sentences): manuscript text for P-heal-nb with the
B5t poll, the new supplementary table, the Tetragon future-work clause and the
database-workload phrase (W07.7). Appends before/after to qa/text_changes.md. Run once."""
from __future__ import annotations

import pathlib

HERE = pathlib.Path(__file__).resolve().parent
PAPER = HERE.parents[1] / "papers"
LOG = HERE.parents[1] / "results/209_gemini_review/qa/text_changes.md"

EDITS = [
    ("W03", "shared/sections/results_compare.tex",
     "P-heal-nb's handling of digest mismatches would avoid this quarantine, but we did not measure the two together. With a 1~s poll, the revoked reads fell only to \\V{bl8.O4.phealxb5t1000.sf}, and the mapper fault (C1) stayed undetected in every mode, because the identities agree.",
     "We therefore repeated the comparison in a separate campaign with P-heal-nb in place of P-heal (Supplementary Table~\\Sref{tab:s-combined-nb}). With the 0.1~s poll, P-heal-nb cut the revoked reads in O4 from \\V{cn9.O4.phealnb.sf} to \\V{cn9.O4.phealnbxb5t100.sf} (B5t alone: \\V{cn9.O4.b5t100.sf}; P-heal with the poll: \\V{cn9.O4.phealxb5t100.sf}) and quarantined no legitimate user in any scenario. P-heal with the poll quarantined \\V{cn9.O4.phealxb5t100.qold} outdated clients in O4 and \\V{cn9.D7.phealxb5t100.qdep} users for deployment faults in D7. Under P-heal-nb the clients that were still behind were refused \\V{cn9.O4.phealnbxb5t100.oldrej} times in O4 without being counted against them. In the other drift scenarios SF and EM stayed at zero, with AF close to P-heal-nb (D7: \\V{cn9.D7.phealnbxb5t100.af} and \\V{cn9.D7.phealnb.af}). With a 1~s poll, the revoked reads in O4 fell only to \\V{bl8.O4.phealxb5t1000.sf} with P-heal and to \\V{cn9.O4.phealnbxb5t1000.sf} with P-heal-nb (separate campaigns), and the mapper fault (C1) stayed undetected in every mode, because the identities agree."),
    ("W03", "korean/sections/results_compare.src.tex",
     "P-heal-nb의 digest 불일치 처리 방식이면 이 격리를 피할 수 있겠지만, 둘을 함께 재지는 않았다. 1~s 조회에서는 회수된 읽기가 \\V{bl8.O4.phealxb5t1000.sf}번까지만 줄었고, mapper 결함(C1)은 identity가 일치하므로 모든 모드에서 탐지되지 않았다.",
     "그래서 P-heal 대신 P-heal-nb로 같은 비교를 별도 캠페인에서 다시 했다(부록 표~\\Sref{tab:s-combined-nb}). 0.1~s 조회를 더한 P-heal-nb는 O4의 회수된 읽기를 \\V{cn9.O4.phealnb.sf}번에서 \\V{cn9.O4.phealnbxb5t100.sf}번으로 줄였고(B5t 단독 \\V{cn9.O4.b5t100.sf}번, 조회를 더한 P-heal \\V{cn9.O4.phealxb5t100.sf}번), 어느 시나리오에서도 정상 사용자를 격리하지 않았다. 조회를 더한 P-heal은 O4에서 오래된 클라이언트 \\V{cn9.O4.phealxb5t100.qold}명을, D7에서 배포 결함 때문에 사용자 \\V{cn9.D7.phealxb5t100.qdep}명을 격리했다. P-heal-nb에서는 아직 뒤처진 클라이언트가 O4에서 \\V{cn9.O4.phealnbxb5t100.oldrej}번 거부되었지만 위반으로 세지지 않았다. 나머지 drift 시나리오에서 SF와 EM은 0이었고, AF는 P-heal-nb와 비슷했다(D7: \\V{cn9.D7.phealnbxb5t100.af}번과 \\V{cn9.D7.phealnb.af}번). 1~s 조회에서는 O4의 회수된 읽기가 P-heal에서 \\V{bl8.O4.phealxb5t1000.sf}번, P-heal-nb에서 \\V{cn9.O4.phealnbxb5t1000.sf}번까지만 줄었고(서로 다른 캠페인), mapper 결함(C1)은 identity가 일치하므로 모든 모드에서 탐지되지 않았다."),
    ("W03", "shared/supplement/s_eval.tex",
     "\\label{tab:s-combined}\n\\centering\\resizebox{\\linewidth}{!}{\\input{\\EvidenceDir/combined.tex}}\n\\end{PBEAtable}\n",
     "\\label{tab:s-combined}\n\\centering\\resizebox{\\linewidth}{!}{\\input{\\EvidenceDir/combined.tex}}\n\\end{PBEAtable}\n\n"
     "\\begin{PBEAtable}\n\\caption{P-heal-nb combined with the B5t poll (separate campaign, Linux; 30 trials per drift scenario, 20 per operational scenario): SF/AF/EM summed over trials, with outdated-client rejections (o) and quarantined legitimate users (q) as superscripts. Lower is better for SF, AF, EM, and q; o counts refusals of clients that are behind the declaration, which are not failures. Example: in O4, P-heal-nb with the 0.1~s poll served \\V{cn9.O4.phealnbxb5t100.sf} revoked reads and quarantined no one, whereas P-heal with the same poll quarantined \\V{cn9.O4.phealxb5t100.qold} legitimate users.}\\label{tab:s-combined-nb}\n\\centering\\resizebox{\\linewidth}{!}{\\input{\\EvidenceDir/combined_nb.tex}}\n\\end{PBEAtable}\n"),
    ("D21", "shared/sections/discussion.tex",
     "but we did not run these products as separately managed policy layers, so the K5 cells of Table~\\ref{tab:compare} remain by construction.",
     "but we did not run these products as separately managed policy layers, so the K5 cells of Table~\\ref{tab:compare} remain by construction. Running them as such a layer, where blocking means killing the worker on this kernel, is future work."),
    ("D21", "korean/sections/discussion.src.tex",
     "이 제품들을 따로 관리하는 정책 계층으로 실행하지는 않았으므로 표~\\ref{tab:compare}의 K5 칸은 여전히 구성상 판단이다.",
     "이 제품들을 따로 관리하는 정책 계층으로 실행하지는 않았으므로 표~\\ref{tab:compare}의 K5 칸은 여전히 구성상 판단이다. 이 커널에서는 막는 것이 곧 worker를 종료시키는 것이 되는데, 그런 계층으로 실행하는 일은 향후 과제로 남긴다."),
    ("W07.7", "shared/sections/discussion.tex",
     "not with distributed storage or replicated state.",
     "not with distributed storage, replicated state, or a production database workload."),
    ("W07.7", "korean/sections/discussion.src.tex",
     "분산 저장소나 복제된 상태로 시험하지는 않았다.",
     "분산 저장소, 복제된 상태, 운영 데이터베이스 작업 부하로 시험하지는 않았다."),
]


def main():
    out = ["", "# Task 209 W03, D21, W07.7 — text changes (before → after)", ""]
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
