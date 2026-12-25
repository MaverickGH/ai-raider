"""Report template i18n (bilingual pentest reports).

Only the report *template* labels/headers are translated here. The model-produced
content (titles, descriptions, PoC, etc.) is written as-is in whatever language the
model returned it.

The report language is a single per-run setting, chosen at startup from
``--report-lang`` (or ``AIRAIDER_REPORT_LANG``), default ``en``. It is a module-level
setting because report writing happens once, in the host process, after the flag is
known — so there is no need to thread it through every call site.
"""

from __future__ import annotations

import os


REPORT_LANGS = ("en", "ru")
_DEFAULT = "en"

LABELS: dict[str, dict[str, str]] = {
    # --- executive report ---
    "report_title": {
        "en": "Penetration test report",
        "ru": "Отчёт о тестировании на проникновение",
    },
    "generated": {"en": "Generated", "ru": "Сформирован"},
    # --- authenticated coverage ---
    "auth_incomplete": {
        "en": "Authenticated coverage is incomplete",
        "ru": "Проверка под учётными записями неполная",
    },
    "auth_incomplete_text": {
        "en": "Some test identities did not work for the whole scan. Areas that need them were "
        "not fully tested, and the absence of findings there does not mean they are secure.",
        "ru": "Часть тестовых учётных записей работала не всё время сканирования. Разделы, для "
        "которых они нужны, проверены не полностью, и отсутствие находок там не означает, что "
        "они защищены.",
    },
    "auth_unused_title": {
        "en": "Unused test identities",
        "ru": "Неиспользованные тестовые учётные записи",
    },
    "auth_problem_failed": {"en": "the login failed", "ru": "вход не удался"},
    "auth_problem_locked": {
        "en": "stopped after repeated failed logins",
        "ru": "вход остановлен после повторных неудач",
    },
    "auth_problem_lost": {
        "en": "the session was lost during the scan",
        "ru": "сессия потеряна во время сканирования",
    },
    "auth_problem_outage": {
        "en": "the session was lost for a part of the scan",
        "ru": "сессия отсутствовала часть времени сканирования",
    },
    "auth_problem_unverified": {
        "en": "the session could not be verified",
        "ru": "сессию не удалось проверить",
    },
    "auth_problem_not_checked": {"en": "never logged in", "ru": "вход не выполнялся"},
    "auth_problem_unused": {
        "en": "no agent used this identity",
        "ru": "ни один агент не использовал эту запись",
    },
    # --- vulnerability card: header ---
    "untitled": {"en": "Untitled vulnerability", "ru": "Уязвимость без названия"},
    "severity": {"en": "Severity", "ru": "Критичность"},
    "detected": {"en": "Detected", "ru": "Обнаружено"},
    # --- vulnerability card: metadata labels ---
    "target": {"en": "Target", "ru": "Цель"},
    "package": {"en": "Package", "ru": "Пакет"},
    "ecosystem": {"en": "Ecosystem", "ru": "Экосистема"},
    "installed_version": {"en": "Installed version", "ru": "Установленная версия"},
    "fixed_version": {"en": "Fixed version", "ru": "Исправленная версия"},
    "introduced_by": {"en": "Introduced by", "ru": "Внесено"},
    "dependency_path": {"en": "Dependency chain", "ru": "Цепочка зависимостей"},
    "endpoint": {"en": "Endpoint", "ru": "Эндпоинт"},
    "method": {"en": "Method", "ru": "Метод"},
    "advisory_cvss": {"en": "Advisory CVSS", "ru": "CVSS бюллетеня"},
    "contextual_cvss_vector": {"en": "Contextual CVSS vector", "ru": "Контекстный вектор CVSS"},
    "confidence": {"en": "Confidence", "ru": "Уверенность"},
    "fix_effort": {"en": "Fix effort", "ru": "Трудоёмкость фикса"},
    # --- vulnerability card: section headers ---
    "description": {"en": "Description", "ru": "Описание"},
    "no_description": {"en": "No description provided.", "ru": "Описание не предоставлено."},
    "evidence": {"en": "Evidence", "ru": "Доказательства"},
    "impact": {"en": "Impact", "ru": "Влияние"},
    "counterevidence": {"en": "Counter-evidence", "ru": "Контрдоказательства"},
    "confidence_rationale": {"en": "Confidence rationale", "ru": "Обоснование уверенности"},
    "severity_change": {"en": "What would change the severity", "ru": "Что изменит критичность"},
    "technical_analysis": {"en": "Technical analysis", "ru": "Технический анализ"},
    "contextual_cvss": {"en": "Contextual CVSS", "ru": "Контекстный CVSS"},
    "code_analysis": {"en": "Code analysis", "ru": "Анализ кода"},
    "location": {"en": "Location", "ru": "Расположение"},
    "lines": {"en": "lines", "ru": "строки"},
    "line": {"en": "line", "ru": "строка"},
    "suggested_fix": {"en": "Suggested fix", "ru": "Предлагаемый фикс"},
    "remediation": {"en": "Remediation", "ru": "Устранение"},
    "fix_verification": {"en": "Fix verification", "ru": "Проверка фикса"},
    "assumptions": {"en": "Assumptions", "ru": "Допущения"},
    # --- update history ---
    "change_history": {"en": "Change history", "ru": "История изменений"},
    "agent": {"en": "agent", "ru": "агент"},
    "updated_fields": {"en": "updated", "ru": "обновил"},
    "removed_stale": {"en": "Removed as stale", "ru": "Убрано как устаревшее"},
    "previous": {"en": "Previous", "ru": "Прежнее"},
    "prev_severity": {"en": "severity", "ru": "критичность"},
    "prev_confidence": {"en": "confidence", "ru": "уверенность"},
    "reason": {"en": "Reason", "ru": "Причина"},
    # --- triage state ---
    "triage": {"en": "Triage", "ru": "Решение по находке"},
    "triage_open": {"en": "Open", "ru": "Открыта"},
    "triage_false_positive": {"en": "False positive", "ru": "Ложное срабатывание"},
    "triage_accepted_risk": {"en": "Accepted risk", "ru": "Риск принят"},
    "triage_fixed": {"en": "Fixed", "ru": "Исправлена"},
    "triage_note_expired": {
        "en": "the acceptance has expired, so the finding is active again",
        "ru": "срок принятия риска истёк, находка снова активна",
    },
    "triage_note_observed_again": {
        "en": "marked as fixed, but observed again",
        "ru": "отмечена как исправленная, но обнаружена снова",
    },
    "triage_possible": {
        "en": "Possible match with an earlier decision (not applied)",
        "ru": "Возможное совпадение с прежним решением (не применено)",
    },
    "author": {"en": "Author", "ru": "Автор"},
    "date": {"en": "Date", "ru": "Дата"},
    "expires": {"en": "Expires", "ru": "Действует до"},
    "suppressed_fmt": {
        "en": "Triaged out (false positive or accepted risk): {n}",
        "ru": "Исключено по решению (ложные срабатывания и принятые риски): {n}",
    },
    # --- retest ---
    "retest_section": {"en": "Retest results", "ru": "Результаты повторной проверки"},
    "retest_of_fmt": {
        "en": "Findings of run {run} were verified again.",
        "ru": "Повторно проверены находки прогона {run}.",
    },
    "retest_original": {"en": "Original finding", "ru": "Исходная находка"},
    "retest_original_evidence": {"en": "Original evidence", "ru": "Исходные доказательства"},
    "retest_verdict": {"en": "Verdict", "ru": "Вердикт"},
    "retest_date": {"en": "Retest date", "ru": "Дата повторной проверки"},
    "retest_evidence": {"en": "Retest evidence", "ru": "Доказательства повторной проверки"},
    "retest_control": {"en": "Functional check", "ru": "Проверка работоспособности"},
    "retest_fixed": {"en": "Fixed", "ru": "Исправлена"},
    "retest_still_vulnerable": {"en": "Still vulnerable", "ru": "Уязвимость сохраняется"},
    "retest_inconclusive": {"en": "Inconclusive", "ru": "Проверка не завершена"},
    "retest_why_not_retested": {
        "en": "No verdict was recorded for this finding.",
        "ru": "Для этой находки вердикт не записан.",
    },
    "retest_why_run_incomplete": {
        "en": "The retest stopped before it completed, so a fix is not confirmed.",
        "ru": "Проверка остановилась до завершения, исправление не подтверждено.",
    },
    "retest_why_target_unreachable": {
        "en": "The target could not be reached.",
        "ru": "Цель была недоступна.",
    },
    "retest_why_login_failed": {
        "en": "The login needed for this test failed.",
        "ru": "Не удался вход, необходимый для проверки.",
    },
    "retest_why_no_proof": {
        "en": "The evidence is not sufficient for a verdict.",
        "ru": "Доказательств недостаточно для вердикта.",
    },
    "retest_why_out_of_scope": {
        "en": "The recorded location is outside the original targets and was not tested.",
        "ru": "Указанное место вне исходных целей и не проверялось.",
    },
    "retest_why_agent_inconclusive": {
        "en": "The test did not give a clear result.",
        "ru": "Проверка не дала однозначного результата.",
    },
    # --- run comparison ---
    "cmp_title": {"en": "Run comparison", "ru": "Сравнение прогонов"},
    "cmp_runs_fmt": {"en": "Old run: {old}. New run: {new}.", "ru": "Старый: {old}. Новый: {new}."},
    "cmp_new": {"en": "New", "ru": "Новые"},
    "cmp_still_present": {"en": "Still present", "ru": "Сохраняются"},
    "cmp_possible_match": {"en": "Possible match", "ru": "Возможное совпадение"},
    "cmp_not_observed": {"en": "Not observed", "ru": "Не обнаружены"},
    "cmp_not_observed_note": {
        "en": "Not observed does not mean fixed. Use a retest to confirm a fix.",
        "ru": "«Не обнаружена» не значит «исправлена». Исправление подтверждает retest.",
    },
    "cmp_possible_note": {
        "en": "These findings are similar but not certain to be the same. Review them.",
        "ru": "Находки похожи, но совпадение не доказано. Проверьте вручную.",
    },
    "cmp_caveats": {"en": "Limits of this comparison", "ru": "Ограничения сравнения"},
    "cmp_none": {"en": "None", "ru": "Нет"},
    "cmp_similar_to": {"en": "similar to", "ru": "похожа на"},
    "area_tested_again": {
        "en": "area tested again, finding not reported",
        "ru": "область проверена снова, находка не заявлена",
    },
    "area_partly_tested": {
        "en": "area only partly tested again",
        "ru": "область проверена снова лишь частично",
    },
    "area_not_tested": {
        "en": "no record that the area was tested again",
        "ru": "нет записи о повторной проверке области",
    },
    "area_no_coverage_data": {
        "en": "no coverage data, so it is unknown whether the area was tested again",
        "ru": "нет данных о покрытии, неизвестно, проверялась ли область снова",
    },
    # --- PDF export (viewer) ---
    "brand": {"en": "AI-Raider", "ru": "AI-Рейдер"},
    "pdf_doc_title": {
        "en": "AI-Raider - security report",
        "ru": "AI-Рейдер — отчёт по безопасности",
    },
    "pdf_kicker": {"en": "PENETRATION TEST REPORT", "ru": "ОТЧЁТ О ТЕСТИРОВАНИИ НА ПРОНИКНОВЕНИЕ"},
    "pdf_cover_title": {"en": "Security Assessment", "ru": "Оценка безопасности"},
    "confidential": {"en": "CONFIDENTIAL", "ru": "КОНФИДЕНЦИАЛЬНО"},
    "m_target": {"en": "TARGET", "ru": "ЦЕЛЬ"},
    "m_run": {"en": "RUN", "ru": "ПРОГОН"},
    "m_scan_mode": {"en": "SCAN MODE", "ru": "РЕЖИМ СКАНА"},
    "m_status": {"en": "STATUS", "ru": "СТАТУС"},
    "m_started": {"en": "STARTED", "ru": "НАЧАТО"},
    "m_completed": {"en": "COMPLETED", "ru": "ЗАВЕРШЕНО"},
    "m_duration": {"en": "DURATION", "ru": "ДЛИТЕЛЬНОСТЬ"},
    "exec_summary": {"en": "Executive Summary", "ru": "Сводка для руководства"},
    "llm_cost": {"en": "LLM cost", "ru": "Стоимость LLM"},
    "findings_section": {"en": "Findings", "ru": "Находки"},
    "total_findings_fmt": {
        "en": "<b>{n}</b> total findings across this assessment.",
        "ru": "Всего находок: <b>{n}</b>.",
    },
    "methodology": {"en": "Methodology", "ru": "Методология"},
    "recommendations": {"en": "Recommendations", "ru": "Рекомендации"},
    "no_findings": {
        "en": "No findings were recorded for this run.",
        "ru": "Для этого прогона находок не зафиксировано.",
    },
    "untitled_finding": {"en": "Untitled finding", "ru": "Находка без названия"},
    "poc": {"en": "Proof of concept", "ru": "Proof of Concept"},
    "poc_script": {"en": "PoC script", "ru": "PoC-скрипт"},
    "page_fmt": {"en": "Page {p} of {n}", "ru": "Страница {p} из {n}"},
}


def _normalize(lang: str | None) -> str:
    value = (lang or "").strip().lower()
    return value if value in REPORT_LANGS else _DEFAULT


_lang: str = _normalize(os.environ.get("AIRAIDER_REPORT_LANG"))


def set_report_lang(lang: str | None) -> None:
    """Set the process-wide report language (called once at CLI startup)."""
    global _lang
    _lang = _normalize(lang)


def get_report_lang() -> str:
    return _lang


def t(key: str, lang: str | None = None) -> str:
    """Translate a template label. Falls back to English, then to the key itself."""
    entry = LABELS.get(key)
    if not entry:
        return key
    chosen = _normalize(lang) if lang is not None else _lang
    return entry.get(chosen) or entry.get("en") or key
