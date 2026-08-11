(() => {
  "use strict";

  const fragmentToken = window.location.hash.slice(1);
  if (fragmentToken) sessionStorage.setItem("secureReviewToken", fragmentToken);
  const token = fragmentToken || sessionStorage.getItem("secureReviewToken") || "";
  if (window.location.hash) history.replaceState(null, "", window.location.pathname);
  const state = {
    review: null,
    activeId: null,
    selected: new Set(),
    view: "findings",
    filters: {
      severity: "all",
      guide: "all",
      language: "all",
      applicability: "all",
      category: "all",
      status: "all",
      file: "all",
    },
    coverageFilters: {
      status: "all",
      guide: "all",
      category: "all",
      language: "all",
    },
    busy: false,
  };

  const app = document.querySelector("#app");

  function node(tag, className, text) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    if (text !== undefined) element.textContent = text;
    return element;
  }

  async function api(path, options = {}) {
    const response = await fetch(path, {
      ...options,
      headers: {
        "Content-Type": "application/json",
        "X-Review-Token": token,
        ...(options.headers || {}),
      },
    });
    const body = await response.json();
    if (!response.ok) throw new Error(body.error || `Request failed: ${response.status}`);
    return body;
  }

  function unique(key) {
    return [...new Set(state.review.findings.map((item) => item[key]))].sort();
  }

  function uniqueArray(key) {
    return [...new Set(state.review.findings.flatMap((item) => item[key] || []))].sort();
  }

  function filteredFindings() {
    return state.review.findings.filter((finding) => {
      const filters = state.filters;
      return (
        (filters.severity === "all" || finding.severity === filters.severity) &&
        (filters.guide === "all" || (finding.guide_names || []).includes(filters.guide)) &&
        (filters.language === "all" || finding.language === filters.language) &&
        (filters.applicability === "all" || (finding.applicability || []).includes(filters.applicability)) &&
        (filters.category === "all" || finding.category === filters.category) &&
        (filters.status === "all" || finding.decision === filters.status) &&
        (filters.file === "all" || finding.file === filters.file)
      );
    });
  }

  function filteredCoverage(needsReviewOnly = false) {
    return (state.review.coverage || []).filter((item) => {
      const filters = state.coverageFilters;
      return (
        (!needsReviewOnly || item.status === "needs_review") &&
        (filters.status === "all" || item.status === filters.status) &&
        (filters.guide === "all" || (item.guide_names || []).includes(filters.guide)) &&
        (filters.category === "all" || item.category === filters.category) &&
        (filters.language === "all" || (item.matched_languages || []).includes(filters.language))
      );
    });
  }

  function selectControl(label, key, values) {
    const wrapper = node("label", "filter");
    wrapper.append(node("span", "filter-label", label));
    const select = node("select");
    select.dataset.filter = key;
    const all = node("option", "", "전체");
    all.value = "all";
    select.append(all);
    values.forEach((value) => {
      const optionLabel = key === "applicability" ? applicabilityLabel(value) : key === "status" ? statusLabel(value) : value;
      const option = node("option", "", optionLabel);
      option.value = value;
      option.selected = state.filters[key] === value;
      select.append(option);
    });
    select.addEventListener("change", () => {
      state.filters[key] = select.value;
      render();
    });
    wrapper.append(select);
    return wrapper;
  }

  function statusLabel(value) {
    return ({ open: "검토 전", accepted: "적용 선택", rejected: "수정안 거절", dismissed: "오탐/수용", applied: "적용 완료" })[value] || value;
  }

  function coverageStatusLabel(value) {
    return ({
      found: "이슈 발견",
      not_found: "검사 완료 · 미발견",
      not_applicable: "적용 대상 아님",
      needs_review: "추가 검토 필요",
    })[value] || value;
  }

  function applicabilityLabel(value) {
    return ({ common: "공통", "language-specific": "언어별" })[value] || value;
  }

  function repositoryPath(finding) {
    return `${state.review.repo_name} / ${finding.file}`;
  }

  function pathLabel(finding, lineRange = "", className = "repository-path") {
    const text = `${repositoryPath(finding)}${lineRange ? `:${lineRange}` : ""}`;
    const label = node("span", className, text);
    label.title = text;
    return label;
  }

  function renderHeader(root) {
    const header = node("header", "topbar");
    const title = node("div");
    title.append(node("div", "eyebrow", state.review.repo_name));
    title.append(node("h1", "", state.review.title));
    header.append(title);
    const counts = node("div", "counts");
    ["critical", "high", "medium", "low"].forEach((severity) => {
      const count = state.review.findings.filter((item) => item.severity === severity).length;
      if (count) counts.append(node("span", `badge severity-${severity}`, `${severity} ${count}`));
    });
    const coverage = state.review.coverage_summary || {};
    counts.append(node("span", "badge coverage-total", `controls ${coverage.total || 0}`));
    if (coverage.needs_review) counts.append(node("span", "badge coverage-needs", `needs review ${coverage.needs_review}`));
    const audit = (state.review.audit || {}).stats || {};
    if (audit.files !== undefined) counts.append(node("span", "badge audit-proof", `files ${audit.files}`));
    if (audit.lines !== undefined) counts.append(node("span", "badge audit-proof", `lines ${audit.lines}`));
    if (audit.candidates !== undefined) counts.append(node("span", "badge audit-proof", `candidates ${audit.candidates}`));
    header.append(counts);
    root.append(header);
  }

  function renderTabs(root) {
    const tabs = node("nav", "view-tabs");
    const items = [
      ["findings", `Findings ${state.review.findings.length}`],
      ["advisories", `Advisories ${(state.review.advisories || []).length}`],
      ["needs_review", `Needs Review ${(state.review.coverage || []).filter((item) => item.status === "needs_review").length}`],
      ["coverage", `Coverage ${(state.review.coverage || []).length}`],
    ];
    items.forEach(([value, label]) => {
      const button = node("button", `view-tab ${state.view === value ? "active" : ""}`, label);
      button.type = "button";
      button.addEventListener("click", () => {
        state.view = value;
        render();
      });
      tabs.append(button);
    });
    root.append(tabs);
  }

  function renderFilters(root) {
    const filters = node("section", "filters");
    filters.append(
      selectControl("심각도", "severity", ["critical", "high", "medium", "low"]),
      selectControl("가이드", "guide", uniqueArray("guide_names")),
      selectControl("언어", "language", unique("language")),
      selectControl("적용 유형", "applicability", uniqueArray("applicability")),
      selectControl("보안 항목", "category", unique("category")),
      selectControl("상태", "status", ["open", "accepted", "rejected", "dismissed", "applied"]),
      selectControl("파일", "file", unique("file"))
    );
    root.append(filters);
  }

  function coverageSelect(label, key, values) {
    const wrapper = node("label", "filter");
    wrapper.append(node("span", "filter-label", label));
    const select = node("select");
    const all = node("option", "", "전체");
    all.value = "all";
    select.append(all);
    values.forEach((value) => {
      const option = node("option", "", key === "status" ? coverageStatusLabel(value) : value);
      option.value = value;
      option.selected = state.coverageFilters[key] === value;
      select.append(option);
    });
    select.addEventListener("change", () => {
      state.coverageFilters[key] = select.value;
      render();
    });
    wrapper.append(select);
    return wrapper;
  }

  function renderAdvisories(root) {
    const section = node("section", "advisory-view");
    const rows = state.review.advisories || [];
    const heading = node("div", "coverage-heading");
    heading.append(
      node("h2", "", "개선권고"),
      node("span", "coverage-count", `${rows.length}건`)
    );
    section.append(heading);
    if (!rows.length) {
      section.append(node("div", "empty coverage-empty", "개선권고 항목이 없습니다."));
      root.append(section);
      return;
    }
    const byFile = new Map();
    rows.forEach((row) => {
      const key = row.file || "(저장소 전역)";
      if (!byFile.has(key)) byFile.set(key, []);
      byFile.get(key).push(row);
    });
    const list = node("div", "advisory-list");
    byFile.forEach((items, file) => {
      const group = node("article", "advisory-group");
      group.append(node("h3", "advisory-file", `${file} (${items.length})`));
      items.forEach((row) => {
        const card = node("div", "advisory-card");
        const header = node("div", "advisory-card-header");
        header.append(
          node("span", `severity severity-${row.severity}`, row.severity),
          node("span", "advisory-title", row.title),
          node("span", "advisory-line", row.start_line ? `:${row.start_line}` : "")
        );
        card.append(header);
        card.append(node("p", "advisory-action", row.action));
        card.append(node("p", "advisory-evidence", row.evidence));
        card.append(node("div", "advisory-basis", (row.guide_basis || []).join(" · ")));
        group.append(card);
      });
      list.append(group);
    });
    section.append(list);
    root.append(section);
  }

  function renderCoverage(root, needsReviewOnly = false) {
    const section = node("section", "coverage-view");
    const toolbar = node("div", "coverage-filters");
    const coverage = state.review.coverage || [];
    const uniqueValues = (key) => [...new Set(coverage.map((item) => item[key]))].sort();
    const uniqueArrays = (key) => [...new Set(coverage.flatMap((item) => item[key] || []))].sort();
    toolbar.append(
      coverageSelect("판정", "status", ["found", "not_found", "needs_review", "not_applicable"]),
      coverageSelect("가이드", "guide", uniqueArrays("guide_names")),
      coverageSelect("분류", "category", uniqueValues("category")),
      coverageSelect("언어", "language", uniqueArrays("matched_languages"))
    );
    section.append(toolbar);
    const visible = filteredCoverage(needsReviewOnly);
    const heading = node("div", "coverage-heading");
    heading.append(
      node("h2", "", needsReviewOnly ? "추가 검토가 필요한 항목" : "가이드 전 항목 검사 결과"),
      node("span", "coverage-count", `${visible.length}개 항목`)
    );
    section.append(heading);
    if (!visible.length) {
      section.append(node("div", "empty coverage-empty", "현재 필터에 해당하는 항목이 없습니다."));
      root.append(section);
      return;
    }
    const list = node("div", "coverage-list");
    visible.forEach((item) => {
      const card = node("article", "coverage-card");
      const header = node("div", "coverage-card-header");
      const title = node("div", "coverage-title");
      title.append(node("span", `coverage-status coverage-status-${item.status}`, coverageStatusLabel(item.status)));
      title.append(node("h3", "", item.title), node("code", "control-id", item.control_id));
      header.append(title, node("span", "coverage-category", item.category));
      card.append(header);
      const tags = node("div", "coverage-tags");
      (item.guide_names || []).forEach((value) => tags.append(node("span", "tag", value)));
      (item.matched_languages || []).forEach((value) => tags.append(node("span", "tag", value)));
      card.append(tags);
      const detail = node("div", "coverage-detail");
      detail.append(labeledText("검사 증적", item.evidence), labeledText("판정 이유 / 잔여 확인사항", item.reason));
      const files = (item.reviewed_files || []).map((file) => `${state.review.repo_name} / ${file}`).join("\n");
      detail.append(labeledText("검토 파일", files));
      const ledger = [
        `sealed scope ${String(item.reviewed_scope_sha256 || "").slice(0, 12)}`,
        `candidates ${(item.candidate_ids || []).length}`,
        `manual checks ${(item.manual_check_ids || []).length}`,
      ].join("\n");
      detail.append(labeledText("전수조사 원장", ledger));
      card.append(detail);
      if ((item.finding_ids || []).length) {
        const links = node("div", "coverage-findings");
        links.append(node("strong", "", "연결된 Findings"));
        item.finding_ids.forEach((id) => {
          const finding = state.review.findings.find((candidate) => candidate.id === id);
          const button = node("button", "finding-link", finding ? `${id} · ${finding.title}` : id);
          button.type = "button";
          button.addEventListener("click", () => {
            state.activeId = id;
            state.view = "findings";
            render();
          });
          links.append(button);
        });
        card.append(links);
      }
      list.append(card);
    });
    section.append(list);
    root.append(section);
  }

  function renderList(root) {
    const sidebar = node("aside", "finding-list");
    const visible = filteredFindings();
    const heading = node("div", "list-heading");
    heading.append(node("strong", "", `Findings ${visible.length}`));
    sidebar.append(heading);
    visible.forEach((finding) => {
      const button = node("button", `finding-card ${state.activeId === finding.id ? "active" : ""}`);
      button.type = "button";
      const row = node("div", "finding-card-row");
      row.append(node("span", `badge severity-${finding.severity}`, finding.severity));
      row.append(node("span", `status status-${finding.decision}`, statusLabel(finding.decision)));
      button.append(row, node("strong", "finding-title", finding.title));
      const tags = node("div", "finding-tags");
      tags.append(node("span", "tag", finding.language));
      (finding.applicability || []).forEach((value) => tags.append(node("span", "tag", applicabilityLabel(value))));
      button.append(tags);
      button.append(pathLabel(finding, finding.start_line, "location repository-path"));
      button.addEventListener("click", () => {
        state.activeId = finding.id;
        render();
      });
      sidebar.append(button);
    });
    root.append(sidebar);
  }

  function labeledText(label, value) {
    const section = node("section", "detail-section");
    section.append(node("h3", "", label), node("p", "", value || "—"));
    return section;
  }

  function renderDiffSide(side, label) {
    const cell = node("div", `diff-side diff-${side.kind}`);
    cell.append(
      node("span", "diff-line-number", side.line ?? ""),
      node("span", "diff-marker", side.kind === "delete" ? "−" : side.kind === "insert" ? "+" : ""),
      node("code", "diff-code", side.text)
    );
    cell.setAttribute("aria-label", `${label} ${side.line ?? "빈 줄"}`);
    return cell;
  }

  function renderSplitDiff(finding) {
    const scroll = node("section", "split-diff-scroll");
    const table = node("div", "split-diff");
    const header = node("div", "diff-header");
    const before = node("div", "diff-heading");
    before.append(node("strong", "", "AS-IS"), pathLabel(finding));
    const after = node("div", "diff-heading");
    after.append(node("strong", "", "TO-BE"), pathLabel(finding));
    header.append(before, after);
    table.append(header);

    (finding.diff_rows || []).forEach((row) => {
      const line = node("div", "diff-row");
      line.append(renderDiffSide(row.old, "AS-IS"), renderDiffSide(row.new, "TO-BE"));
      table.append(line);
    });
    scroll.append(table);
    return scroll;
  }

  async function decide(finding, decision, comment) {
    state.busy = true;
    render();
    try {
      const result = await api("/api/decision", {
        method: "POST",
        body: JSON.stringify({ id: finding.id, decision, comment }),
      });
      state.review = result.review;
      if (decision === "accepted") state.selected.add(finding.id);
      else state.selected.delete(finding.id);
    } catch (error) {
      alert(error.message);
    } finally {
      state.busy = false;
      render();
    }
  }

  function renderDetail(root) {
    const visible = filteredFindings();
    const finding = visible.find((item) => item.id === state.activeId) || visible[0];
    const detail = node("main", "detail");
    if (!finding) {
      detail.append(node("div", "empty", "현재 필터에 해당하는 finding이 없습니다."));
      root.append(detail);
      return;
    }
    state.activeId = finding.id;
    const title = node("div", "detail-title");
    title.append(node("span", `badge severity-${finding.severity}`, finding.severity));
    title.append(node("span", "tag", finding.language));
    title.append(node("h2", "", finding.title));
    title.append(pathLabel(finding, `${finding.start_line}-${finding.end_line}`, "location repository-path"));
    detail.append(title);
    detail.append(labeledText("Evidence", finding.evidence));
    detail.append(renderSplitDiff(finding));
    const context = node("div", "context-grid");
    context.append(
      labeledText("수정 이유", finding.reason),
      labeledText("공격 시나리오", finding.attack_scenario),
      labeledText("영향", finding.impact)
    );
    const basis = (finding.bases || []).map((item) => {
      const scope = applicabilityLabel(item.applicability);
      const reference = item.reference ? `\n${item.reference}` : "";
      return `[${scope}] ${item.guide} · ${item.control} · ${item.title}${reference}`;
    }).join("\n\n");
    context.append(labeledText("근거", basis));
    detail.append(context);

    const controls = node("section", "decision-panel");
    const textarea = node("textarea");
    textarea.placeholder = "거절·오탐 판단 근거 또는 리뷰 의견";
    textarea.value = finding.comment || "";
    textarea.disabled = finding.decision === "applied";
    controls.append(textarea);
    const buttons = node("div", "decision-buttons");
    const acceptLabel = finding.apply_supported ? "Apply 선택" : `${finding.language} 자동 적용 미지원`;
    const accept = node("button", "primary", acceptLabel);
    accept.disabled = state.busy || !finding.apply_supported || finding.decision === "applied";
    accept.addEventListener("click", () => decide(finding, "accepted", textarea.value));
    const reject = node("button", "", "수정안 거절");
    reject.disabled = state.busy || finding.decision === "applied";
    reject.addEventListener("click", () => decide(finding, "rejected", textarea.value));
    const dismiss = node("button", "", "오탐/위험 수용");
    dismiss.disabled = state.busy || finding.decision === "applied";
    dismiss.addEventListener("click", () => decide(finding, "dismissed", textarea.value));
    buttons.append(accept, reject, dismiss);
    controls.append(buttons);
    detail.append(controls);
    root.append(detail);
  }

  async function applySelected() {
    const ids = [...state.selected];
    if (!ids.length) return;
    if (!confirm(`${ids.length}개 수정사항을 working tree에 반영할까요?`)) return;
    state.busy = true;
    render();
    try {
      const result = await api("/api/apply", { method: "POST", body: JSON.stringify({ ids }) });
      state.review = result.review;
      state.selected.clear();
    } catch (error) {
      alert(error.message);
    } finally {
      state.busy = false;
      render();
    }
  }

  async function finishReview() {
    state.busy = true;
    render();
    try {
      await api("/api/finish", { method: "POST", body: "{}" });
      app.textContent = "";
      const done = node("div", "finished");
      done.append(node("div", "finished-icon", "✓"), node("h1", "", "리뷰가 완료되었습니다."));
      done.append(node("p", "", "Codex로 돌아가 재검사와 테스트 결과를 확인하세요."));
      app.append(done);
    } catch (error) {
      state.busy = false;
      alert(error.message);
      render();
    }
  }

  function renderFooter(root) {
    const footer = node("footer", "actionbar");
    footer.append(node("span", "selection", `${state.selected.size}개 적용 선택`));
    const actions = node("div", "footer-actions");
    const apply = node("button", "primary", state.busy ? "처리 중…" : "선택 사항 일괄 반영");
    apply.disabled = state.busy || state.selected.size === 0;
    apply.addEventListener("click", applySelected);
    const finish = node("button", "finish", "리뷰 종료");
    finish.disabled = state.busy;
    finish.addEventListener("click", finishReview);
    actions.append(apply, finish);
    footer.append(actions);
    root.append(footer);
  }

  function render() {
    app.textContent = "";
    if (!state.review) {
      app.append(node("div", "loading", "리뷰 데이터를 불러오는 중…"));
      return;
    }
    const shell = node("div", "shell");
    renderHeader(shell);
    renderTabs(shell);
    if (state.view === "findings") {
      renderFilters(shell);
      const workspace = node("div", "workspace");
      renderList(workspace);
      renderDetail(workspace);
      shell.append(workspace);
    } else if (state.view === "advisories") {
      renderAdvisories(shell);
    } else {
      renderCoverage(shell, state.view === "needs_review");
    }
    renderFooter(shell);
    app.append(shell);
  }

  render();
  api("/api/review")
    .then((review) => {
      state.review = review;
      state.activeId = review.findings[0]?.id || null;
      review.findings
        .filter((item) => item.decision === "accepted" && item.apply_supported)
        .forEach((item) => state.selected.add(item.id));
      render();
    })
    .catch((error) => {
      app.textContent = "";
      app.append(node("div", "error", `리뷰를 열 수 없습니다: ${error.message}`));
    });
})();
