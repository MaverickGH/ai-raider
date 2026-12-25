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
    "results_incomplete": {
        "en": "Incomplete results: network enforcement was lost during the scan, so targets may "
        "have looked unreachable. Do not read missing findings as a clean result.",
        "ru": "Результаты неполные: во время сканирования пропал контроль сети, поэтому цели "
        "могли выглядеть недоступными. Отсутствие находок не означает, что проблем нет.",
    },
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
    "auth_gaps_title": {
        "en": "Periods without a confirmed session",
        "ru": "Периоды без подтверждённой сессии",
    },
    "auth_gap_expired": {"en": "the session did not work", "ru": "сессия не работала"},
    "auth_gap_unverified": {
        "en": "the session could not be verified",
        "ru": "сессию не удалось проверить",
    },
    "auth_gap_open_fmt": {
        "en": "results from this period that were not repeated: {n}",
        "ru": "результатов этого периода, которые не проверены повторно: {n}",
    },
    "auth_gap_settled": {
        "en": "no recorded result rests on it",
        "ru": "ни один записанный результат на нём не основан",
    },
    "auth_rotation_title": {
        "en": "Identities whose session cookie the site changes during a session, so that a "
        "silent new login after a lost session cannot be detected",
        "ru": "Учётные записи, у которых сайт меняет сессионную cookie во время сессии, поэтому "
        "незаметный повторный вход после потери сессии обнаружить нельзя",
    },
    "auth_same_title": {
        "en": "Identities that may be the same account; access-control tests between them "
        "prove nothing",
        "ru": "Учётные записи, которые могут быть одной и той же; проверки разграничения "
        "доступа между ними ничего не доказывают",
    },
    "auth_same_user": {"en": "same user name", "ru": "одинаковое имя пользователя"},
    "auth_same_session": {
        "en": "same session value",
        "ru": "одинаковое значение сессии",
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
    "triage_note_severity_raised": {
        "en": "decided for a lower severity, so the finding is active again",
        "ru": "решение принято для меньшей критичности, находка снова активна",
    },
    "triage_note_severity_unknown": {
        "en": "the decision does not record a severity, so the finding stays active",
        "ru": "в решении не указана критичность, находка остаётся активной",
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
    "retest_why_session_gap": {
        "en": "The session of a test identity was not confirmed when this was tested.",
        "ru": "Во время этой проверки сессия тестовой учётной записи не была подтверждена.",
    },
    "retest_why_no_proof": {
        "en": "The evidence is not sufficient for a verdict.",
        "ru": "Доказательств недостаточно для вердикта.",
    },
    "retest_why_did_not_run": {
        "en": "The evidence says that the test did not run.",
        "ru": "Судя по доказательствам, проверка не выполнялась.",
    },
    "retest_why_action_stopped": {
        "en": "The rules of the test stopped an action that may have been part of the proof.",
        "ru": "Правила теста остановили действие, которое могло быть частью проверки.",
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
    # --- audit sections ---
    "not_recorded": {"en": "not recorded", "ru": "не записано"},
    "not_mapped": {"en": "not mapped", "ru": "не сопоставлено"},
    "finding": {"en": "Finding", "ru": "Находка"},
    "file": {"en": "File", "ru": "Файл"},
    "version": {"en": "version", "ru": "версия"},
    "sev_critical": {"en": "Critical", "ru": "Критическая"},
    "sev_high": {"en": "High", "ru": "Высокая"},
    "sev_medium": {"en": "Medium", "ru": "Средняя"},
    "sev_low": {"en": "Low", "ru": "Низкая"},
    "sev_info": {"en": "Info", "ru": "Справочная"},
    "sev_unknown": {"en": "Unknown", "ru": "Неизвестная"},
    "client": {"en": "Client", "ru": "Заказчик"},
    "tester_company": {"en": "Tested by", "ru": "Исполнитель"},
    "ai_written": {
        "en": "The text below was written by the AI agent.",
        "ru": "Текст ниже написан ИИ-агентом.",
    },
    "part_management": {"en": "Summary for management", "ru": "Главное для руководства"},
    "part_technical": {"en": "Technical part", "ru": "Техническая часть"},
    "part_engagement": {"en": "Engagement and methodology", "ru": "Условия и методология"},
    "part_coverage": {"en": "Test coverage", "ru": "Покрытие проверками"},
    "part_standards": {"en": "Standards mapping", "ru": "Сопоставление со стандартами"},
    "part_signoff": {"en": "Tester sign-off", "ru": "Заключение тестировщика"},
    "mgmt_active": {"en": "Active findings", "ru": "Активные находки"},
    "mgmt_by_severity": {"en": "By severity", "ru": "По критичности"},
    "mgmt_triaged": {"en": "Triaged out", "ru": "Исключено по решению"},
    "mgmt_coverage": {"en": "Test coverage", "ru": "Покрытие проверками"},
    "mgmt_coverage_fmt": {
        "en": "{n} test categories ({summary})",
        "ru": "категорий проверок: {n} ({summary})",
    },
    "mgmt_key_findings": {"en": "Most severe findings", "ru": "Самые серьёзные находки"},
    "mgmt_more_fmt": {
        "en": "{n} more finding(s) are in the technical part.",
        "ru": "Ещё находок в технической части: {n}.",
    },
    # --- tester review ---
    "tester_review": {"en": "Tester review", "ru": "Проверка тестировщиком"},
    "review_confirmed": {"en": "Confirmed", "ru": "Подтверждена"},
    "review_rejected": {"en": "Rejected", "ru": "Отклонена"},
    "review_not_reviewed": {"en": "Not reviewed", "ru": "Не проверена"},
    "review_none": {
        "en": "Not reviewed by a human tester",
        "ru": "Не проверено тестировщиком-человеком",
    },
    "review_none_detail": {
        "en": "An AI-assisted tool produced this report, and no person has confirmed its findings.",
        "ru": "Отчёт создан инструментом с ИИ, человек его находки не подтверждал.",
    },
    "review_changed": {
        "en": "A sign-off exists, but files of the run changed after it, so it no longer applies.",
        "ru": "Заключение есть, но файлы прогона изменились после него, поэтому оно не действует.",
    },
    "review_by_fmt": {
        "en": "Reviewed by {tester} on {date}.",
        "ru": "Проверено: {tester}, {date}.",
    },
    "review_findings_fmt": {"en": "Findings: {summary}.", "ru": "Находки: {summary}."},
    "reviewer": {"en": "Reviewer", "ru": "Проверяющий"},
    "credentials": {"en": "Credentials", "ru": "Квалификация"},
    "organization": {"en": "Organization", "ru": "Организация"},
    "signed_at": {"en": "Signed", "ru": "Подписано"},
    "statement": {"en": "Statement", "ru": "Заявление"},
    "final_hash": {"en": "final hash", "ru": "последний хеш"},
    "signoff_hashes": {"en": "Files reviewed", "ru": "Проверенные файлы"},
    "signoff_how": {
        "en": "A qualified tester records their review with: ai-raider report sign",
        "ru": "Квалифицированный тестировщик фиксирует проверку командой: ai-raider report sign",
    },
    "signoff_integrity_note": {
        "en": "These hashes show whether the files changed after the review. They are not a "
        "cryptographic signature and do not prove the identity of the reviewer.",
        "ru": "Эти хеши показывают, менялись ли файлы после проверки. Это не криптографическая "
        "подпись, личность проверяющего они не доказывают.",
    },
    "count_confirmed": {"en": "confirmed", "ru": "подтверждено"},
    "count_rejected": {"en": "rejected", "ru": "отклонено"},
    "count_not_reviewed": {"en": "not reviewed", "ru": "не проверено"},
    # --- values from run.json ---
    "status_completed": {"en": "completed", "ru": "завершён"},
    "status_running": {"en": "running, not complete", "ru": "выполняется, не завершён"},
    "status_paused": {"en": "paused, not complete", "ru": "приостановлен, не завершён"},
    "status_stopped": {"en": "stopped, not complete", "ru": "остановлен, не завершён"},
    "status_interrupted": {"en": "interrupted, not complete", "ru": "прерван, не завершён"},
    "status_failed": {"en": "failed, not complete", "ru": "сбой, не завершён"},
    "mode_quick": {"en": "quick", "ru": "быстрый"},
    "mode_standard": {"en": "standard", "ru": "стандартный"},
    "mode_deep": {"en": "deep", "ru": "глубокий"},
    "unit_hours": {"en": "h", "ru": " ч"},
    "unit_minutes": {"en": "m", "ru": " мин"},
    "unit_seconds": {"en": "s", "ru": " с"},
    "not_available": {"en": "n/a", "ru": "н/д"},
    # --- engagement and methodology ---
    "scope_heading": {"en": "Scope", "ru": "Область проверки"},
    "engagement_name": {"en": "Engagement", "ru": "Проект"},
    "engagement_ref": {"en": "Reference", "ru": "Номер документа"},
    "authorization": {"en": "Authorization", "ru": "Разрешение на проверку"},
    "targets": {"en": "Targets", "ru": "Цели"},
    "policy_scope": {"en": "Scope set by the policy", "ru": "Область по политике"},
    "exclusions": {"en": "Exclusions", "ru": "Исключения"},
    "exclusions_none": {"en": "none recorded", "ru": "не записаны"},
    "forbidden_actions": {"en": "Forbidden actions", "ru": "Запрещённые действия"},
    "rate_limit": {"en": "Requests per second, at most", "ru": "Запросов в секунду, не более"},
    "testing_window": {"en": "Testing window", "ru": "Окно тестирования"},
    "policy_hash": {"en": "Policy SHA-256", "ru": "SHA-256 политики"},
    "execution_heading": {"en": "Execution", "ru": "Проведение"},
    "started": {"en": "Started", "ru": "Начало"},
    "completed": {"en": "Completed", "ru": "Окончание"},
    "scan_status": {"en": "Status", "ru": "Статус"},
    "scan_mode": {"en": "Scan mode", "ru": "Режим"},
    "tool_version": {"en": "Tool", "ru": "Инструмент"},
    "models": {"en": "AI models", "ru": "Модели ИИ"},
    "triage_decisions": {"en": "Triage decisions", "ru": "Решения по находкам"},
    "triage_from_base_fmt": {
        "en": "{n}, read from the base revision {ref} ({commit}).",
        "ru": "{n}, прочитаны из базовой ревизии {ref} ({commit}).",
    },
    "triage_from_file_fmt": {
        "en": "{n}, read from {path}.",
        "ru": "{n}, прочитаны из {path}.",
    },
    "triage_not_applied": {
        "en": "None applied: the base revision could not be read.",
        "ru": "Не применялись: не удалось прочитать базовую ревизию.",
    },
    "triage_ignored_fmt": {
        "en": "Ignored because they exist only in the change under test: {n}.",
        "ru": "Не учтены, так как есть только в проверяемом изменении: {n}.",
    },
    "ai_statement": {
        "en": "This test was AI-assisted: autonomous AI agents planned the tests, ran them and "
        "wrote the findings. A finding counts as confirmed by a person only where the tester "
        "sign-off says so.",
        "ru": "Проверка проведена с помощью ИИ: автономные ИИ-агенты планировали тесты, выполняли "
        "их и описывали находки. Находка считается подтверждённой человеком, только если это "
        "указано в заключении тестировщика.",
    },
    "method_text": {
        "en": "The approach follows the usual phases of a penetration test: scoping, "
        "reconnaissance, mapping of the attack surface, vulnerability analysis, exploitation as "
        "proof, and reporting. Test categories come from OWASP WSTG {wstg}. The documents below "
        "are references for the approach, not a claim that every step in them was carried out.",
        "ru": "Подход следует обычным этапам теста на проникновение: определение границ, разведка, "
        "построение карты поверхности атаки, анализ уязвимостей, эксплуатация как доказательство "
        "и отчёт. Категории проверок взяты из OWASP WSTG {wstg}. Документы ниже служат ориентиром "
        "и не означают, что выполнен каждый описанный в них шаг.",
    },
    "method_ref_nist": {
        "en": "NIST SP 800-115, Technical Guide to Information Security Testing and Assessment",
        "ru": "NIST SP 800-115, Technical Guide to Information Security Testing and Assessment",
    },
    "method_ref_ptes": {
        "en": "PTES, Penetration Testing Execution Standard",
        "ru": "PTES, Penetration Testing Execution Standard",
    },
    "method_ref_wstg": {
        "en": "OWASP WSTG, Web Security Testing Guide",
        "ru": "OWASP WSTG, Web Security Testing Guide",
    },
    "approach": {"en": "Approach", "ru": "Подход"},
    "limitations": {"en": "Limitations", "ru": "Ограничения"},
    "lim_point_in_time": {
        "en": "The results describe the targets at the time of the test.",
        "ru": "Результаты описывают цели на момент проверки.",
    },
    "lim_ai": {
        "en": "AI agents can miss vulnerabilities and can report false ones. Findings need review "
        "by a qualified tester.",
        "ru": "ИИ-агенты могут пропускать уязвимости и сообщать о ложных. Находки должен проверить "
        "квалифицированный тестировщик.",
    },
    "lim_absence": {
        "en": "The absence of a finding does not prove the absence of a vulnerability.",
        "ru": "Отсутствие находки не доказывает отсутствие уязвимости.",
    },
    "lim_incomplete_fmt": {
        "en": "The scan did not complete (status: {status}), so part of the scope may not have "
        "been reached.",
        "ru": "Скан не завершён (статус: {status}), часть области могла остаться непроверенной.",
    },
    "unfinished": {"en": "The scan is incomplete", "ru": "Скан не завершён"},
    "unfinished_budget": {
        "en": "it reached its --max-budget limit.",
        "ru": "достигнут лимит --max-budget.",
    },
    "unfinished_budget_exceeded": {
        "en": "it reached its --max-budget limit.",
        "ru": "достигнут лимит --max-budget.",
    },
    "unfinished_budget_unknown": {
        "en": "the LLM provider returned no cost, so --max-budget could not be enforced.",
        "ru": "провайдер LLM не вернул стоимость, поэтому лимит --max-budget не соблюсти.",
    },
    "unfinished_provider_quota": {
        "en": "the LLM provider account is out of quota or credits.",
        "ru": "у учётной записи провайдера LLM закончилась квота или средства.",
    },
    "unfinished_rate_limited": {
        "en": "the LLM provider kept rejecting calls with a rate limit.",
        "ru": "провайдер LLM отклонял запросы из-за ограничения частоты.",
    },
    "unfinished_refused": {
        "en": "the model refused to continue.",
        "ru": "модель отказалась продолжать.",
    },
    "unfinished_max_turns": {
        "en": "the main agent used all of its turns.",
        "ru": "главный агент израсходовал все свои ходы.",
    },
    "unfinished_no_final_report": {
        "en": "the main agent stopped without a final report.",
        "ru": "главный агент остановился без итогового отчёта.",
    },
    "unfinished_error": {
        "en": "it ended with an error.",
        "ru": "он прерван из-за ошибки.",
    },
    "unfinished_interrupted": {
        "en": "it was interrupted.",
        "ru": "он был прерван.",
    },
    "unfinished_running": {
        "en": "it is still running, or its process ended abruptly.",
        "ru": "он ещё выполняется или его процесс внезапно завершился.",
    },
    "unfinished_testing_window_closed": {
        "en": "the engagement's testing window closed.",
        "ru": "закрылось окно тестирования.",
    },
    "unfinished_network_enforcement_lost": {
        "en": "network enforcement was lost, so targets may have looked unreachable. Missing "
        "findings are not a clean result.",
        "ru": "пропал контроль сети, поэтому цели могли выглядеть недоступными. Отсутствие находок "
        "не означает, что проблем нет.",
    },
    "unfinished_audit_log_failed": {
        "en": "the audit log could not be kept.",
        "ru": "не удалось вести журнал аудита.",
    },
    "unfinished_unknown": {
        "en": "the cause was not recorded.",
        "ru": "причина не записана.",
    },
    "lim_unjudged_fmt": {
        "en": "Actions blocked because the model that judges them failed: {n}. This was a fault "
        "and not a rule of the test, so the scan is not complete.",
        "ru": "Действия, заблокированные из-за сбоя модели, которая их проверяет: {n}. Это сбой, а "
        "не правило теста, поэтому сканирование неполное.",
    },
    "lim_held_back_fmt": {
        "en": "Actions stopped by the engagement policy or by action approvals: {n}. What they "
        "were meant to show was not tested. They are listed in audit.jsonl.",
        "ru": "Действия, остановленные политикой проекта или проверкой действий: {n}. То, что они "
        "должны были показать, не проверено. Они перечислены в audit.jsonl.",
    },
    "lim_forbidden_fmt": {
        "en": "The engagement forbids these kinds of action: {actions}. Weaknesses that only they "
        "reveal were not tested.",
        "ru": "Политика проекта запрещает такие действия: {actions}. Уязвимости, которые видны "
        "только с их помощью, не проверялись.",
    },
    "lim_out_of_scope_fmt": {
        "en": "Coverage records about addresses outside of the scope: {n}. They do not count as "
        "tested.",
        "ru": "Записи о покрытии по адресам вне области проверки: {n}. Они не считаются "
        "проверенными.",
    },
    "lim_unreadable_fmt": {
        "en": "Not tested in {target}, because the user running the scan may not read them ({n}): "
        "{names}",
        "ru": "Не проверено в {target}, так как у пользователя, запустившего скан, нет прав на "
        "чтение ({n}): {names}",
    },
    "lim_excluded_fmt": {
        "en": "Not tested in {target}, left out with --copy-exclude: {names}",
        "ru": "Не проверено в {target}, исключено через --copy-exclude: {names}",
    },
    "lim_git_configuration_fmt": {
        "en": "Not tested in {target}, Git configurations that are damaged or links: {names}",
        "ru": "Не проверено в {target}, повреждённые настройки Git или ссылки: {names}",
    },
    "names_more_fmt": {"en": " and {n} more", "ru": " и ещё {n}"},
    "cov_missing_part": {
        "en": "Parts of the target were not tested, so no category is shown as fully tested. They "
        "are listed under the limitations.",
        "ru": "Часть цели не проверялась, поэтому ни одна категория не отмечена как проверенная. "
        "Список приведён в ограничениях.",
    },
    "lim_diff_scope": {
        "en": "Changed files were in focus, not the whole code base.",
        "ru": "Проверялись прежде всего изменённые файлы, а не весь код.",
    },
    "lim_quick": {
        "en": "The scan ran in quick mode, which favors speed over depth.",
        "ru": "Скан выполнен в быстром режиме: скорость важнее глубины.",
    },
    "lim_no_coverage": {
        "en": "The run has no coverage records, so every category is shown as not tested.",
        "ru": "В прогоне нет записей о покрытии, поэтому все категории отмечены как непроверенные.",
    },
    "lim_coverage_incomplete": {
        "en": "The coverage record is incomplete, so no category is shown as fully tested.",
        "ru": "Запись о покрытии неполная, поэтому ни одна категория не отмечена как проверенная.",
    },
    "withdrawn_serious": {
        "en": "Withdrawn high and critical reports",
        "ru": "Отозванные отчёты высокой и критической важности",
    },
    "withdrawn_note": {
        "en": "The agents filed these reports and later withdrew them as disproved. They are not "
        "counted as findings. Check the reasons.",
        "ru": "Агенты подали эти отчёты, а затем отозвали их как опровергнутые. Они не "
        "считаются находками. Проверьте причины.",
    },
    "withdrawn_by": {"en": "Withdrawn by", "ru": "Кто отозвал"},
    "withdrawn_reason": {"en": "Reason", "ru": "Причина"},
    "reduced_serious": {
        "en": "Lowered high and critical reports",
        "ru": "Пониженные отчёты высокой и критической важности",
    },
    "reduced_note": {
        "en": "These reports were high or critical, and an agent later rated them lower or changed "
        "them so that a triage decision covers them. Check the reasons.",
        "ru": "Эти отчёты имели высокую или критическую важность, а затем агент понизил её или "
        "изменил отчёт так, что на него распространяется решение триажа. Проверьте причины.",
    },
    "reduced_by": {"en": "Changed by", "ru": "Кто изменил"},
    "reduced_triaged": {"en": "triaged", "ru": "закрыта триажем"},
    "lim_withdrawn_fmt": {
        "en": "Reports withdrawn by the agents as disproved: {n}. They are not counted here. The "
        "reasons are in run.json.",
        "ru": "Отчёты, отозванные агентами как опровергнутые: {n}. Здесь они не учтены. Причины "
        "указаны в run.json.",
    },
    "lim_gaps_fmt": {
        "en": "Known coverage gaps: {n}. They are listed in coverage.json.",
        "ru": "Известные пробелы в покрытии: {n}. Они перечислены в coverage.json.",
    },
    "lim_pci": {
        "en": "PCI DSS penetration testing (requirement 11.4) needs the entity's own defined "
        "methodology and a qualified, organizationally independent tester. This report alone does "
        "not meet that requirement.",
        "ru": "Тест на проникновение по PCI DSS (требование 11.4) требует собственной утверждённой "
        "методологии и квалифицированного организационно независимого тестировщика. Один этот "
        "отчёт требование не выполняет.",
    },
    "lim_no_certification": {
        "en": "This report does not certify or claim compliance with any standard.",
        "ru": "Отчёт не является сертификатом и не заявляет о соответствии какому-либо стандарту.",
    },
    # --- coverage matrix ---
    "cov_intro": {
        "en": "Categories of OWASP WSTG {wstg}, filled from the coverage records of the agents. "
        "The matrix shows what was looked at. It does not say that a category passed.",
        "ru": "Категории OWASP WSTG {wstg}, заполнены по записям агентов о покрытии. Таблица "
        "показывает, что проверялось, но не означает, что проверка пройдена.",
    },
    "cov_no_data": {
        "en": "There are no coverage records for this run.",
        "ru": "Для этого прогона нет записей о покрытии.",
    },
    "cov_category": {"en": "Category", "ru": "Категория"},
    "cov_status": {"en": "Status", "ru": "Статус"},
    "cov_tests": {"en": "Tests with a record", "ru": "Тесты с записью"},
    "cov_tests_fmt": {"en": "{done} of {total}", "ru": "{done} из {total}"},
    "cov_records": {"en": "Records", "ru": "Записи"},
    "cov_tested": {"en": "Tested", "ru": "Проверено"},
    "cov_partly_tested": {"en": "Partly tested", "ru": "Проверено частично"},
    "cov_not_tested": {"en": "Not tested", "ru": "Не проверено"},
    "cov_not_applicable": {"en": "Not applicable", "ru": "Неприменимо"},
    "cov_tested_means": {
        "en": "every test of the category has a closed record and the run completed.",
        "ru": "у каждого теста категории есть закрытая запись, прогон завершён.",
    },
    "cov_partly_tested_means": {
        "en": "there are records, but not for every test, or some are still open or give no "
        "evidence.",
        "ru": "записи есть, но не для каждого теста, либо часть из них не закрыта или не "
        "подкреплена доказательствами.",
    },
    "cov_not_tested_means": {
        "en": "there is no record, or the rules of the engagement stopped the work. Treat the "
        "category as unexamined.",
        "ru": "записей нет, либо правила проекта остановили работу. Считайте категорию "
        "непроверенной.",
    },
    "cov_not_applicable_means": {
        "en": "every record says that the category does not apply to the targets.",
        "ru": "по всем записям категория к целям не относится.",
    },
    "cov_named_tests": {"en": "Tests with a record", "ru": "Тесты, для которых есть запись"},
    "cov_no_evidence": {"en": "No evidence given", "ru": "Доказательства не приведены"},
    "cov_no_evidence_note": {
        "en": "An agent recorded these as clean without saying what it tested. They do not count "
        "as tested.",
        "ru": "Агент записал, что проблем нет, но не указал, что именно проверил. Такие записи "
        "не считаются проверкой.",
    },
    "cov_unmatched": {
        "en": "Records outside of the WSTG categories",
        "ru": "Записи вне категорий WSTG",
    },
    "cov_unmatched_note": {
        "en": "These risk areas were recorded but could not be assigned to a category.",
        "ru": "Эти области риска записаны, но не отнесены ни к одной категории.",
    },
    # --- standards mapping ---
    "std_intro": {
        "en": "References are looked up from the CWE of each finding in fixed tables; a vulnerable "
        "dependency is mapped as such, not by the CWE of its own bug. They show which part of a "
        "standard a finding relates to, not whether the standard is met. PCI DSS references matter "
        "only for systems in its scope.",
        "ru": "Ссылки находятся по CWE каждой находки в фиксированных таблицах; уязвимая "
        "зависимость сопоставляется именно как зависимость. Они показывают, к "
        "какой части стандарта относится находка, а не выполнен ли стандарт. Ссылки на PCI DSS "
        "важны только для систем в его области действия.",
    },
    "std_editions": {"en": "Editions used", "ru": "Использованные редакции"},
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
    "llm_cost_estimate": {"en": "LLM cost (estimate)", "ru": "Стоимость LLM (оценка)"},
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
