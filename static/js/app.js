
"use strict";

// ========================================
// PhishAware - Main JavaScript
// ========================================

// URL Scanner elements
const form = document.querySelector("#scan-form");
const result = document.querySelector("#scan-result");
const btn = document.querySelector("#scan-btn");

// CSRF token provided by Flask in index.html
const csrfToken = document.querySelector(
    'meta[name="csrf-token"]'
)?.content;

// Sidebar links are normal page links; the active one is set by the server.

// ========================================
// Helper Functions
// ========================================


// Shows a limited number of items and reveals more with a "Show more" button.
function createPager(items, button, pageSize) {
    let matches = items.slice();
    let limit = pageSize;

    function render() {
        const visible = new Set(matches.slice(0, limit));

        items.forEach((item) => {
            item.hidden = !visible.has(item);
        });

        if (!button) return;

        const remaining = matches.length - limit;

        if (remaining > 0) {
            button.hidden = false;
            button.textContent =
                `Show more (${Math.min(pageSize, remaining)} of ${remaining} remaining)`;
        } else {
            button.hidden = true;
        }
    }

    if (button) {
        button.addEventListener("click", () => {
            limit += pageSize;
            render();
        });
    }

    return {
        // Call whenever the search or filters change.
        setMatches(newMatches) {
            matches = newMatches;
            limit = pageSize;
            render();
        },
    };
}

const LIST_PAGE_SIZE = 10;

// Safely create HTML elements containing text
function textEl(tag, text) {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
}

// A URL must look like https://example.com (a real domain or IP address).
function isValidUrlInput(value) {
    if (!value || /\s/.test(value)) return false;

    let parsed;

    try {
        parsed = new URL(value.includes("://") ? value : "https://" + value);
    } catch (error) {
        return false;
    }

    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;

    const host = parsed.hostname;

    const isIPv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
    const isIPv6 = host.startsWith("[");
    const isDomain =
        /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$/i.test(host);

    return isIPv4 || isIPv6 || isDomain;
}

// Display scanner results
function displayScanResult(data, saved) {
    const title = textEl(
        "h4",
        `RISK: ${data.level}  •  ${data.score}/100`
    );

    title.style.color =
        data.level === "HIGH" ? "#ff5757" :
        data.level === "MEDIUM" ? "#f5b942" :
        "#36e5a3";

    const address = textEl("p", data.url);

    const indicators = document.createElement("ul");

    for (const indicator of data.indicators) {
        indicators.append(
            textEl("li", indicator)
        );
    }

    const disclaimer = textEl(
        "p",
        data.disclaimer || ""
    );

    const status = textEl(
        "p",
        saved
            ? "✓ Scan saved successfully to Scan History."
            : "Scan completed. Sign in to save scans to history."
    );

    status.style.color = saved
        ? "#36e5a3"
        : "#b9a6e8";

    result.replaceChildren(
        title,
        address,
        indicators,
        disclaimer,
        status
    );
}

// ========================================
// URL Scanner
// ========================================

if (form && result && btn) {
    form.addEventListener("submit", async event => {
        event.preventDefault();

        const urlInput = document.querySelector("#url");

        if (!urlInput) {
            return;
        }

        const url = urlInput.value.trim();

        if (!isValidUrlInput(url)) {
            result.hidden = false;

            const warning = textEl(
                "p",
                "Please enter a valid URL, for example https://example.com"
            );
            warning.style.color = "#ffcc44";
            result.replaceChildren(warning);
            return;
        }

        result.hidden = false;
        result.replaceChildren(
            textEl("p", "Analyzing URL patterns...")
        );

        btn.disabled = true;

        try {
            // Step 1: Perform public URL risk analysis
            const scanResponse = await fetch("/api/scan", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "X-CSRFToken": csrfToken
                },
                body: JSON.stringify({ url })
            });

            const scanData = await scanResponse.json();

            if (!scanResponse.ok) {
                throw new Error(
                    scanData.error || "URL scan failed."
                );
            }

            // Display the scan result immediately
            displayScanResult(scanData, false);

            // Step 2: Attempt to save for logged-in users
            let saveResponse;

            try {
                saveResponse = await fetch("/api/scans", {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-CSRFToken": csrfToken
                    },
                    body: JSON.stringify({ url }),
                    redirect: "manual"
                });
            } catch (saveError) {
                console.warn(
                    "Scan completed, but saving was unavailable.",
                    saveError
                );
                return;
            }

            // Visitors who aren't logged in cannot save
            if (
                saveResponse.type === "opaqueredirect" ||
                saveResponse.status === 0 ||
                saveResponse.status === 401 ||
                (
                    saveResponse.status >= 300 &&
                    saveResponse.status < 400
                )
            ) {
                return;
            }

            // Keep displaying the scan result if saving fails
            if (!saveResponse.ok) {
                console.warn(
                    "Scan completed, but the result was not saved."
                );

                const message = textEl(
                    "p",
                    "Scan completed, but saving failed."
                );

                message.style.color = "#ffcc44";
                result.append(message);
                return;
            }

            // Saved successfully
            const savedData = await saveResponse.json();

            displayScanResult(savedData, true);

        } catch (error) {
            result.replaceChildren(
                textEl(
                    "p",
                    error.message || "Something went wrong."
                )
            );
        } finally {
            btn.disabled = false;
        }
    });

}


// ==========================================
// MODULE 2 — THREAT SEARCH AND FILTER
// ==========================================

const threatSearchInput = document.querySelector("#threat-search");
const threatRiskFilter = document.querySelector("#threat-risk-filter");
const threatStatusFilter = document.querySelector("#threat-status-filter");
const threatCards = Array.from(document.querySelectorAll(".threat-card"));
const threatSearchCount = document.querySelector("#threat-search-count");
const threatNoResults = document.querySelector("#threat-no-results");

const threatPager = threatCards.length
    ? createPager(
        threatCards,
        document.querySelector("#threat-show-more"),
        LIST_PAGE_SIZE
    )
    : null;

function filterThreats() {
    if (!threatSearchInput || !threatRiskFilter || !threatPager) return;

    const searchText = threatSearchInput.value.trim().toLowerCase();
    const selectedRisk = threatRiskFilter.value;
    const selectedStatus = threatStatusFilter ? threatStatusFilter.value : "ALL";

    const matches = threatCards.filter((card) => {
        const matchesSearch = card.textContent.toLowerCase().includes(searchText);
        const matchesRisk = selectedRisk === "ALL" || card.dataset.risk === selectedRisk;
        const matchesStatus = selectedStatus === "ALL" || card.dataset.status === selectedStatus;

        return matchesSearch && matchesRisk && matchesStatus;
    });

    if (threatSearchCount) {
        threatSearchCount.textContent = `${matches.length} matching threat(s)`;
    }

    if (threatNoResults) {
        threatNoResults.hidden = matches.length !== 0;
    }

    threatPager.setMatches(matches);
}

if (threatSearchInput && threatRiskFilter && threatPager) {
    threatSearchInput.addEventListener("input", filterThreats);
    threatRiskFilter.addEventListener("change", filterThreats);

    if (threatStatusFilter) {
        threatStatusFilter.addEventListener("change", filterThreats);
    }

    filterThreats();
}


// MODULE 2 — CUSTOM DELETE CONFIRMATION

const deleteDialog = document.querySelector("#threat-delete-dialog");
const cancelThreatDelete = document.querySelector("#cancel-threat-delete");
const confirmThreatDelete = document.querySelector("#confirm-threat-delete");

let selectedThreatDeleteForm = null;

if (deleteDialog && cancelThreatDelete && confirmThreatDelete) {
    document.querySelectorAll(".threat-delete-trigger").forEach((button) => {
        button.addEventListener("click", () => {
            selectedThreatDeleteForm = button.closest("form");
            deleteDialog.showModal();
        });
    });

    cancelThreatDelete.addEventListener("click", () => {
        deleteDialog.close();
    });

    confirmThreatDelete.addEventListener("click", () => {
        if (selectedThreatDeleteForm) {
            confirmThreatDelete.disabled = true;
            selectedThreatDeleteForm.requestSubmit();
        }
    });

    deleteDialog.addEventListener("close", () => {
        selectedThreatDeleteForm = null;
        confirmThreatDelete.disabled = false;
    });
}

// ==========================================
// MODULE 2 — OFFICIAL SITE DIRECTORY
// ==========================================

(function () {
    const cards = Array.from(document.querySelectorAll(".dir-list .dir-card"));
    const searchInput = document.getElementById("dir-search");
    const categoryFilter = document.getElementById("dir-category-filter");
    const countEl = document.getElementById("dir-count");
    const noResults = document.getElementById("dir-no-results");

    // ---- Search, filter and "show more" ----
    const dirPager = cards.length
        ? createPager(cards, document.getElementById("dir-show-more"), LIST_PAGE_SIZE)
        : null;

    function filterDirectory() {
        if (!searchInput || !categoryFilter || !dirPager) return;

        const text = searchInput.value.trim().toLowerCase();
        const category = categoryFilter.value;

        const matches = cards.filter((card) => {
            const haystack = (
                card.dataset.brand + " " + card.dataset.domain
            ).toLowerCase();

            return (
                haystack.includes(text) &&
                (category === "ALL" || card.dataset.category === category)
            );
        });

        if (countEl) countEl.textContent = `${matches.length} matching site(s)`;
        if (noResults) noResults.hidden = matches.length !== 0 || cards.length === 0;

        dirPager.setMatches(matches);
    }

    if (searchInput && categoryFilter) {
        searchInput.addEventListener("input", filterDirectory);
        categoryFilter.addEventListener("change", filterDirectory);
        filterDirectory();
    }

    // ---- Address checker ----
    const checkInput = document.getElementById("dir-check-input");
    const checkBtn = document.getElementById("dir-check-btn");
    const checkResult = document.getElementById("dir-check-result");

    function hostFrom(value) {
        let v = value.trim().toLowerCase();
        if (!v) return null;
        if (!v.includes("://")) v = "http://" + v;

        try {
            let host = new URL(v).hostname.replace(/\.$/, "");
            if (host.startsWith("www.")) host = host.slice(4);
            return host.includes(".") ? host : null;
        } catch (e) {
            return null;
        }
    }

    function showCheck(kind, message) {
        checkResult.hidden = false;
        checkResult.className = "dir-check-result " + kind;
        checkResult.textContent = message;
    }

    function runCheck() {
        if (!checkInput || !checkResult) return;

        const host = hostFrom(checkInput.value);

        if (!host) {
            showCheck("neutral", "Enter a full website address, for example bank.example.com.");
            return;
        }

        // 1. Exact match, or a subdomain of an official domain.
        for (const card of cards) {
            const domain = card.dataset.domain;

            if (host === domain || host.endsWith("." + domain)) {
                showCheck(
                    "good",
                    `✔ ${host} matches the official domain of ${card.dataset.brand} (${domain}). ` +
                    "Still, only log in if you typed the address yourself or opened it from the official app."
                );
                return;
            }
        }

        // 2. Contains a listed brand's name but is not its domain: classic look-alike.
        for (const card of cards) {
            const label = card.dataset.domain.split(".")[0];

            if (label.length >= 4 && host.includes(label)) {
                showCheck(
                    "bad",
                    `⚠ ${host} looks similar to ${card.dataset.brand}, but the official domain is ` +
                    `${card.dataset.domain}. This may be a fake site — do not enter any details.`
                );
                return;
            }
        }

        // 3. Unknown.
        showCheck(
            "neutral",
            `${host} is not in the directory. That does not mean it is safe or unsafe — ` +
            "the brand may simply not be listed yet. Be careful before logging in."
        );
    }

    if (checkBtn && checkInput) {
        checkBtn.addEventListener("click", runCheck);
        checkInput.addEventListener("keydown", (event) => {
            if (event.key === "Enter") {
                event.preventDefault();
                runCheck();
            }
        });
    }

    // ---- Confirmation dialogs (delete entry / withdraw suggestion) ----
    function setupConfirm(triggerClass, dialogId, cancelId, confirmId) {
        const dialog = document.getElementById(dialogId);
        if (!dialog) return;

        let pendingForm = null;

        document.addEventListener("click", function (event) {
            const trigger = event.target.closest("." + triggerClass);

            if (trigger) {
                pendingForm = trigger.closest("form");
                dialog.showModal();
                return;
            }

            if (event.target.id === cancelId) {
                dialog.close();
                pendingForm = null;
            }

            if (event.target.id === confirmId && pendingForm) {
                const form = pendingForm;
                pendingForm = null;
                dialog.close();
                sessionStorage.setItem(
                    "phishaware_scroll_position",
                    String(window.scrollY)
                );
                form.submit();
            }
        });
    }

    setupConfirm("dir-delete-trigger", "dir-delete-dialog", "cancel-dir-delete", "confirm-dir-delete");
    setupConfirm("dir-withdraw-trigger", "dir-withdraw-dialog", "cancel-dir-withdraw", "confirm-dir-withdraw");
})();


/* MODULE 3 — COMMUNITY POST DELETE CONFIRMATION */

document.addEventListener("click", function (event) {
    const button = event.target.closest(".community-delete-trigger");

    if (!button) return;

    const dialog = document.querySelector("#community-delete-dialog");
    const form = button.closest("form");

    if (!dialog || !form) return;

    dialog.showModal();

    const cancelButton = document.querySelector("#cancel-community-delete");
    const confirmButton = document.querySelector("#confirm-community-delete");

    cancelButton.onclick = function () {
        dialog.close();
    };

    confirmButton.onclick = function () {
        form.requestSubmit();
    };
});


/* Keep scroll position after saving edits or deleting records */

(function () {
    const storageKey = "phishaware_scroll_position";

    // Restore the previous position after a form submission.
    const savedPosition = sessionStorage.getItem(storageKey);

    if (savedPosition !== null) {
        sessionStorage.removeItem(storageKey);

        const restorePosition = () => {
            window.scrollTo({
                top: Number(savedPosition),
                left: 0,
                behavior: "instant"
            });
        };

        // Prevent automatic smooth scrolling.
        document.documentElement.style.scrollBehavior = "auto";

        restorePosition();

        window.addEventListener("load", restorePosition, { once: true });
    }

    // Remember the position before submitting a form.
    document.addEventListener("submit", function (event) {
        const form = event.target;

        if (!(form instanceof HTMLFormElement)) return;

        if (form.method.toLowerCase() === "post") {
            sessionStorage.setItem(
                storageKey,
                String(window.scrollY)
            );
        }
    }, true);
})();


/* MODULE 4 — CUSTOM DELETE COMMENT DIALOG */

(function () {
    let pendingCommentDeleteForm = null;

    document.addEventListener("click", function (event) {
        const deleteButton = event.target.closest(
            ".community-comment-delete-btn"
        );

        if (!deleteButton) return;

        event.preventDefault();

        pendingCommentDeleteForm = deleteButton.closest("form");

        const dialog = document.getElementById("comment-delete-dialog");

        if (dialog) {
            dialog.showModal();
        }
    });

    document.addEventListener("click", function (event) {
        if (event.target.id === "cancel-comment-delete") {
            document.getElementById("comment-delete-dialog").close();
            pendingCommentDeleteForm = null;
        }

        if (event.target.id === "confirm-comment-delete") {
            if (!pendingCommentDeleteForm) return;

            const form = pendingCommentDeleteForm;
            pendingCommentDeleteForm = null;

            document.getElementById("comment-delete-dialog").close();

            // Preserve scroll position before submitting.
            sessionStorage.setItem(
                "phishaware_scroll_position",
                String(window.scrollY)
            );

            form.submit();
        }
    });

    document.addEventListener("close", function (event) {
        if (event.target.id === "comment-delete-dialog") {
            pendingCommentDeleteForm = null;
        }
    }, true);
})();




/* MODULE 7 — DELETE LESSON CONFIRMATION */

document.addEventListener("DOMContentLoaded", function () {
    const dialog = document.getElementById("learning-delete-dialog");
    const cancelButton = document.getElementById("cancel-learning-delete");
    const confirmButton = document.getElementById("confirm-learning-delete");

    if (!dialog || !cancelButton || !confirmButton) {
        console.error("Cyber Learning delete dialog elements not found.");
        return;
    }

    let pendingForm = null;

    // Stop deletion BEFORE the form submits.
    document.addEventListener("submit", function (event) {
        const form = event.target;

        if (!form.matches(".learning-delete-form")) return;

        event.preventDefault();

        pendingForm = form;
        dialog.showModal();
    });

    cancelButton.addEventListener("click", function () {
        dialog.close();
        pendingForm = null;
    });

    confirmButton.addEventListener("click", function () {
        if (!pendingForm) return;

        const form = pendingForm;
        pendingForm = null;

        sessionStorage.setItem(
            "phishaware_scroll_position",
            String(window.scrollY)
        );

        dialog.close();
        form.submit();
    });

    dialog.addEventListener("close", function () {
        pendingForm = null;
    });
});


/* MODULE 8 — DELETE QUIZ QUESTION POPUP */

function setupQuizDeletePopup() {
    const dialog = document.getElementById("quiz-delete-dialog");
    const cancelButton = document.getElementById("cancel-quiz-delete");
    const confirmButton = document.getElementById("confirm-quiz-delete");

    if (!dialog || !cancelButton || !confirmButton) {
        console.error("Quiz delete popup elements are missing.");
        return;
    }

    let pendingForm = null;

    document.querySelectorAll(".quiz-delete-form").forEach(function (form) {
        form.addEventListener("submit", function (event) {
            event.preventDefault();

            pendingForm = form;
            dialog.showModal();
        });
    });

    cancelButton.addEventListener("click", function () {
        dialog.close();
        pendingForm = null;
    });

    confirmButton.addEventListener("click", function () {
        if (!pendingForm) return;

        const form = pendingForm;
        pendingForm = null;

        sessionStorage.setItem(
            "phishaware_scroll_position",
            String(window.scrollY)
        );

        dialog.close();
        form.submit();
    });

    dialog.addEventListener("close", function () {
        pendingForm = null;
    });
}

if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", setupQuizDeletePopup);
} else {
    setupQuizDeletePopup();
}


/* ==========================================
   MODULE 8 — SECURITY QUIZ SUBMISSION
   ========================================== */

document.addEventListener("DOMContentLoaded", function () {
    const quizContainer = document.getElementById("security-quiz-form");
    const submitButton = document.getElementById("quiz-submit-btn");
    const resultsContainer = document.getElementById("quiz-results");

    if (!quizContainer || !submitButton || !resultsContainer) return;

    submitButton.addEventListener("click", async function () {
        const questionCards = quizContainer.querySelectorAll(".quiz-question-card");
        const answers = {};

        questionCards.forEach(function (card) {
            const selected = card.querySelector('input[type="radio"]:checked');

            if (selected) {
                const questionId = selected.name.replace("question_", "");
                answers[questionId] = selected.value;
            }
        });

        if (Object.keys(answers).length !== questionCards.length) {
    const warningDialog = document.getElementById("quiz-unanswered-dialog");

    if (warningDialog) {
        warningDialog.showModal();
    }

    return;
}

        submitButton.disabled = true;
        submitButton.textContent = "Checking Answers...";

        try {
            const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content;

            const response = await fetch("/quiz/submit", {
                method: "POST",
                headers: {
                    "Content-Type": "application/json",
                    "X-CSRFToken": csrfToken
                },
                body: JSON.stringify({ answers: answers })
            });

            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(data.message || "Unable to submit quiz.");
            }

            resultsContainer.replaceChildren();

            const heading = document.createElement("h3");
            heading.textContent = `Your Score: ${data.score}/${data.total} (${data.percentage}%)`;
            resultsContainer.appendChild(heading);

            data.results.forEach(function (result, index) {
                const item = document.createElement("div");
                item.className = "quiz-result-item";

                const status = document.createElement("strong");
                status.textContent = result.is_correct
                    ? `✓ Question ${index + 1}: Correct`
                    : `✗ Question ${index + 1}: Incorrect`;

                const answer = document.createElement("p");
                answer.textContent = `Correct Answer: ${result.correct_answer}`;

                const explanation = document.createElement("p");
                explanation.textContent = result.explanation;

                item.append(status, answer, explanation);
                resultsContainer.appendChild(item);
            });


/* Highlight selected answers after grading */

data.results.forEach(function (result) {
    const card = Array.from(questionCards).find(function (item) {
        return item.querySelector(
            `input[name="question_${result.question_id}"]`
        );
    });

    if (!card) return;

    card.querySelectorAll(".quiz-option").forEach(function (option) {
        const radio = option.querySelector('input[type="radio"]');
        if (!radio) return;

        if (radio.value === result.correct_answer) {
            option.classList.add("quiz-answer-correct");
        } else if (radio.checked && !result.is_correct) {
            option.classList.add("quiz-answer-incorrect");
        }

        radio.disabled = true;
    });
});

/* Add Retake Quiz button */

const retakeButton = document.createElement("button");
retakeButton.type = "button";
retakeButton.className = "quiz-retake-btn";
retakeButton.textContent = "↻ Retake Quiz";

retakeButton.addEventListener("click", function () {
    questionCards.forEach(function (card) {
        card.querySelectorAll(".quiz-option").forEach(function (option) {
            option.classList.remove(
                "quiz-answer-correct",
                "quiz-answer-incorrect"
            );

            const radio = option.querySelector('input[type="radio"]');

            if (radio) {
                radio.checked = false;
                radio.disabled = false;
            }
        });
    });

    resultsContainer.replaceChildren();
    resultsContainer.hidden = true;

    submitButton.disabled = false;
    submitButton.textContent = "Submit Quiz";

    quizContainer.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
});

/* Download result as PDF (name, score, date, wrong answers + explanations) */

const actions = document.createElement("div");
actions.className = "quiz-result-actions";

let guestNameInput = null;

if (!resultsContainer.dataset.userName) {
    guestNameInput = document.createElement("input");
    guestNameInput.type = "text";
    guestNameInput.maxLength = 60;
    guestNameInput.className = "quiz-pdf-name";
    guestNameInput.placeholder = "Your name (shown on the PDF)";
    guestNameInput.setAttribute("aria-label", "Your name for the PDF");
    actions.appendChild(guestNameInput);
}

const pdfButton = document.createElement("button");
pdfButton.type = "button";
pdfButton.className = "quiz-pdf-btn";
pdfButton.textContent = "⬇ Download Result (PDF)";

pdfButton.addEventListener("click", async function () {
    pdfButton.disabled = true;
    pdfButton.textContent = "Preparing PDF...";

    try {
        const pdfResponse = await fetch("/quiz/result-pdf", {
            method: "POST",
            headers: {
                "Content-Type": "application/json",
                "X-CSRFToken": document.querySelector('meta[name="csrf-token"]')?.content
            },
            body: JSON.stringify({
                answers: answers,
                name: guestNameInput ? guestNameInput.value : ""
            })
        });

        if (!pdfResponse.ok) {
            let message = "Unable to create the PDF.";

            try {
                message = (await pdfResponse.json()).message || message;
            } catch (e) {}

            throw new Error(message);
        }

        const blob = await pdfResponse.blob();
        const url = URL.createObjectURL(blob);
        const link = document.createElement("a");

        link.href = url;
        link.download = "PhishAware-Quiz-Result.pdf";
        document.body.appendChild(link);
        link.click();
        link.remove();

        setTimeout(function () { URL.revokeObjectURL(url); }, 2000);
    } catch (error) {
        alert(error.message);
    } finally {
        pdfButton.disabled = false;
        pdfButton.textContent = "⬇ Download Result (PDF)";
    }
});

actions.append(pdfButton, retakeButton);
resultsContainer.appendChild(actions);

            resultsContainer.hidden = false;
            resultsContainer.scrollIntoView({ behavior: "smooth", block: "start" });

            submitButton.textContent = "Quiz Submitted";

        } catch (error) {
            resultsContainer.replaceChildren();

            const message = document.createElement("p");
            message.textContent = error.message;
            resultsContainer.appendChild(message);

            resultsContainer.hidden = false;

            submitButton.disabled = false;
            submitButton.textContent = "Submit Quiz";
        }
    });
});


/* MODULE 8 — UNANSWERED QUIZ POPUP */

document.addEventListener("DOMContentLoaded", function () {
    const warningDialog = document.getElementById("quiz-unanswered-dialog");
    const okButton = document.getElementById("quiz-unanswered-ok");

    if (!warningDialog || !okButton) return;

    okButton.addEventListener("click", function () {
        warningDialog.close();
    });
});


/* ==========================================
   MODULE 8 — QUIZ PERFORMANCE CHART
   ========================================== */

document.addEventListener("DOMContentLoaded", function () {
    const canvas = document.getElementById("quiz-performance-chart");
    const dataElement = document.getElementById("quiz-chart-data");

    if (!canvas || !dataElement) return;

    let chartData;

    try {
        chartData = JSON.parse(dataElement.textContent);
    } catch (error) {
        console.error("Unable to load quiz chart data:", error);
        return;
    }

    if (!Array.isArray(chartData) || chartData.length === 0) return;

    const context = canvas.getContext("2d");
    if (!context) return;


    // MODULE 8 — QUIZ CHART TOOLTIP
    const tooltip = document.createElement("div");
    tooltip.className = "quiz-chart-tooltip";
    tooltip.style.cssText = `
        position: absolute;
        display: none;
        pointer-events: none;
        padding: 9px 13px;
        background: #17132b;
        border: 1px solid #a66eff;
        border-radius: 8px;
        color: #00e6ad;
        font: bold 12px Consolas, monospace;
        box-shadow: 0 8px 24px rgba(0,0,0,0.4);
        z-index: 10;
        white-space: nowrap;
    `;

    const chartWrapper = canvas.parentElement;
    chartWrapper.style.position = "relative";
    chartWrapper.appendChild(tooltip);

    let chartPoints = [];

    function drawQuizChart() {
        const container = canvas.parentElement;
        const width = container.clientWidth;
        const height = 300;

        if (width <= 0) return;

        const pixelRatio = window.devicePixelRatio || 1;

        canvas.width = Math.round(width * pixelRatio);
        canvas.height = Math.round(height * pixelRatio);

        canvas.style.width = width + "px";
        canvas.style.height = height + "px";

        context.setTransform(pixelRatio, 0, 0, pixelRatio, 0, 0);
        context.clearRect(0, 0, width, height);

        const left = 52;
        const right = 24;
        const top = 32;
        const bottom = 46;

        const plotWidth = width - left - right;
        const plotHeight = height - top - bottom;

        if (plotWidth <= 0 || plotHeight <= 0) return;

        context.font = "12px Consolas, monospace";
        context.textAlign = "right";
        context.textBaseline = "middle";

        // Draw percentage grid lines
        for (let percentage = 0; percentage <= 100; percentage += 25) {
            const y = top + plotHeight * (1 - percentage / 100);

            context.beginPath();
            context.strokeStyle = "rgba(166, 110, 255, 0.18)";
            context.lineWidth = 1;
            context.moveTo(left, y);
            context.lineTo(width - right, y);
            context.stroke();

            context.fillStyle = "#a99bbf";
            context.fillText(percentage + "%", left - 10, y);
        }

        const points = chartData.map(function (item, index) {
            const percentage = Math.max(
                0,
                Math.min(100, Number(item.percentage) || 0)
            );

            const x = chartData.length === 1
                ? left + plotWidth / 2
                : left + (index / (chartData.length - 1)) * plotWidth;

            const y = top + plotHeight * (1 - percentage / 100);

            return { x, y, percentage };
        });

                chartPoints = points;

        // Draw neon-green connecting line
        if (points.length > 1) {
            context.beginPath();
            context.strokeStyle = "#00e6ad";
            context.lineWidth = 3;
            context.lineJoin = "round";

            points.forEach(function (point, index) {
                if (index === 0) {
                    context.moveTo(point.x, point.y);
                } else {
                    context.lineTo(point.x, point.y);
                }
            });

            context.stroke();
        }

        // Draw score markers and attempt labels
        points.forEach(function (point, index) {
            context.beginPath();
            context.fillStyle = "#00e6ad";
            context.arc(point.x, point.y, 5, 0, Math.PI * 2);
            context.fill();

            context.beginPath();
            context.strokeStyle = "#101827";
            context.lineWidth = 2;
            context.arc(point.x, point.y, 5, 0, Math.PI * 2);
            context.stroke();

            context.fillStyle = "#c59bff";
            context.textAlign = "center";
            context.textBaseline = "top";
            context.fillText(
                "#" + (index + 1),
                point.x,
                height - bottom + 12
            );
        });
    }


    // Show exact score when hovering over a chart point
    canvas.addEventListener("mousemove", function (event) {
        const rect = canvas.getBoundingClientRect();

        const mouseX = event.clientX - rect.left;
        const mouseY = event.clientY - rect.top;

        const hoveredIndex = chartPoints.findIndex(function (point) {
            return Math.hypot(
                point.x - mouseX,
                point.y - mouseY
            ) <= 14;
        });

        if (hoveredIndex === -1) {
            tooltip.style.display = "none";
            return;
        }

        const point = chartPoints[hoveredIndex];

        tooltip.textContent =
            `Attempt #${hoveredIndex + 1}: ${point.percentage}%`;

        tooltip.style.display = "block";

        const tooltipWidth = tooltip.offsetWidth;
        const wrapperWidth = chartWrapper.clientWidth;

        tooltip.style.left =
            Math.max(
                0,
                Math.min(
                    point.x + 12,
                    wrapperWidth - tooltipWidth
                )
            ) + "px";

        tooltip.style.top =
            Math.max(0, point.y - 42) + "px";
    });

    canvas.addEventListener("mouseleave", function () {
        tooltip.style.display = "none";
    });

    drawQuizChart();

    window.addEventListener("resize", drawQuizChart);
});


// ==========================================
// MODULE 3 — INCIDENT DATE FIELD (merged community + incident posts)
// Shows the optional incident date only when the category is
// "I experienced an incident".
// ==========================================

(function () {
    function syncIncidentField(select) {
        const form = select.closest("form");
        if (!form) return;

        const field = form.querySelector(".incident-date-field");
        if (!field) return;

        const isIncident = select.value === field.dataset.incidentCategory;
        field.hidden = !isIncident;

        const typeSelect = field.querySelector(".incident-type-select");

        if (typeSelect) {
            typeSelect.required = isIncident;
        }

        // Never send stale incident details for non-incident posts.
        if (!isIncident) {
            const dateInput = field.querySelector('input[type="date"]');
            if (dateInput) dateInput.value = "";
            if (typeSelect) typeSelect.value = "";
        }
    }

    document.addEventListener("change", function (event) {
        if (event.target.classList.contains("post-category-select")) {
            syncIncidentField(event.target);
        }
    });

    document
        .querySelectorAll(".post-category-select")
        .forEach(syncIncidentField);
})();


// ==========================================
// MODULE 5 — SPOT THE PHISH
// ==========================================

(function () {
    const csrf = document.querySelector('meta[name="csrf-token"]')?.content;

    function sessionScroll() {
        sessionStorage.setItem("phishaware_scroll_position", String(window.scrollY));
    }

    // ---- Answering a scenario ----
    document.addEventListener("click", async function (event) {
        const choice = event.target.closest(".spot-choice");

        if (choice) {
            const card = choice.closest(".spot-card");
            if (!card) return;

            const buttons = card.querySelectorAll(".spot-choice");
            buttons.forEach((b) => (b.disabled = true));

            try {
                const response = await fetch(card.dataset.answerUrl, {
                    method: "POST",
                    headers: {
                        "Content-Type": "application/json",
                        "X-CSRFToken": csrf,
                    },
                    body: JSON.stringify({ answer: choice.dataset.answer }),
                });

                const data = await response.json();

                if (!response.ok || !data.success) {
                    throw new Error(data.message || "Could not check your answer.");
                }

                showSpotResult(card, choice.dataset.answer, data);
            } catch (error) {
                buttons.forEach((b) => (b.disabled = false));
                alert(error.message || "Something went wrong.");
            }
            return;
        }

        const retry = event.target.closest(".spot-retry");

        if (retry) {
            const card = retry.closest(".spot-card");
            card.querySelector(".spot-result").hidden = true;
            card.classList.remove("answered-right", "answered-wrong");
            card.querySelectorAll(".spot-choice").forEach((b) => {
                b.disabled = false;
                b.classList.remove("picked");
            });
        }
    });

    function showSpotResult(card, picked, data) {
        const result = card.querySelector(".spot-result");
        const verdict = result.querySelector(".spot-verdict");
        const flags = result.querySelector(".spot-flags");
        const saved = result.querySelector(".spot-saved");

        card.classList.toggle("answered-right", data.correct);
        card.classList.toggle("answered-wrong", !data.correct);

        card.querySelectorAll(".spot-choice").forEach((b) => {
            b.classList.toggle("picked", b.dataset.answer === picked);
        });

        verdict.textContent =
            (data.correct ? "✓ Correct! " : "✗ Not quite. ") +
            (data.is_phishing
                ? "This was a phishing attempt."
                : "This one was legitimate.");
        verdict.className = "spot-verdict " + (data.correct ? "good" : "bad");

        // Build the list with textContent so admin-written text can never inject HTML.
        flags.replaceChildren();
        (data.red_flags || []).forEach((line) => {
            const li = document.createElement("li");
            li.textContent = line;
            flags.appendChild(li);
        });

        saved.textContent =
            data.note ||
            (data.saved
                ? "Saved to your history — refresh to update your accuracy."
                : "Log in to save your answers and track your accuracy.");

        result.hidden = false;

        if (data.progress) {
            updateDailyProgress(data.progress);
        }
    }

    // Daily challenge: update the progress bar, streak and completion banner.
    function updateDailyProgress(progress) {
        const answered = document.getElementById("daily-answered");
        const bar = document.getElementById("daily-bar");
        const streak = document.getElementById("daily-streak-now");
        const best = document.getElementById("daily-best");
        const complete = document.getElementById("daily-complete");
        const score = document.getElementById("daily-score");

        if (answered) answered.textContent = progress.answered;

        if (bar && progress.total) {
            bar.style.width =
                Math.round((progress.answered * 100) / progress.total) + "%";
        }

        if (streak) streak.textContent = progress.streak;
        if (best) best.textContent = progress.best;

        if (complete && progress.completed) {
            if (score) score.textContent = progress.correct;
            complete.hidden = false;
        }
    }

    // ---- Delete scenario (admin) confirmation ----
    (function () {
        const dialog = document.getElementById("spot-delete-dialog");
        if (!dialog) return;

        let pendingForm = null;

        document.addEventListener("click", function (event) {
            const trigger = event.target.closest(".spot-delete-trigger");

            if (trigger) {
                pendingForm = trigger.closest("form");
                dialog.showModal();
                return;
            }

            if (event.target.id === "cancel-spot-delete") {
                dialog.close();
                pendingForm = null;
            }

            if (event.target.id === "confirm-spot-delete" && pendingForm) {
                const form = pendingForm;
                pendingForm = null;
                dialog.close();
                sessionScroll();
                form.submit();
            }
        });
    })();

    // ---- Clear my history confirmation ----
    (function () {
        const dialog = document.getElementById("spot-clear-dialog");
        if (!dialog) return;

        let pendingForm = null;

        document.addEventListener("click", function (event) {
            const trigger = event.target.closest(".spot-clear-trigger");

            if (trigger) {
                pendingForm = trigger.closest("form");
                dialog.showModal();
                return;
            }

            if (event.target.id === "cancel-spot-clear") {
                dialog.close();
                pendingForm = null;
            }

            if (event.target.id === "confirm-spot-clear" && pendingForm) {
                const form = pendingForm;
                pendingForm = null;
                dialog.close();
                sessionScroll();
                form.submit();
            }
        });
    })();
})();



// ==========================================
// INCIDENT REPORTS — "THIS HAPPENED TO ME TOO" + MONTHLY CHART
// ==========================================

(function () {
    const csrf = document.querySelector('meta[name="csrf-token"]')?.content;

    // ---- "This happened to me too" toggle ----
    document.addEventListener("click", async function (event) {
        const button = event.target.closest(".metoo-btn");

        if (!button || button.disabled) return;

        button.disabled = true;

        try {
            const response = await fetch(button.dataset.url, {
                method: "POST",
                headers: { "X-CSRFToken": csrf },
            });

            const data = await response.json();

            if (!response.ok || !data.success) {
                throw new Error(data.message || "Something went wrong.");
            }

            button.classList.toggle("active", data.active);
            button.setAttribute("aria-pressed", data.active ? "true" : "false");
            button.querySelector(".metoo-count").textContent = data.count;
        } catch (error) {
            alert(error.message);
        } finally {
            button.disabled = false;
        }
    });

    // ---- Stacked bar chart: incident types per month ----
    const holder = document.getElementById("incident-chart");
    const dataEl = document.getElementById("incident-chart-data");

    if (!holder || !dataEl) return;

    let chart;

    try {
        chart = JSON.parse(dataEl.textContent);
    } catch (error) {
        return;
    }

    if (!chart.total) {
        const empty = document.createElement("p");
        empty.className = "community-no-comments";
        empty.textContent = "No incident reports in the last 6 months yet.";
        holder.appendChild(empty);
        return;
    }

    const COLORS = {
        "Phishing": "#ff6878",
        "Online Scam": "#ffbe3c",
        "Account Compromise": "#a66eff",
        "Malware": "#38bdf8",
        "Identity Theft": "#f472b6",
        "Other": "#8f99a8",
    };

    const NS = "http://www.w3.org/2000/svg";

    function svg(tag, attrs, text) {
        const node = document.createElementNS(NS, tag);
        Object.entries(attrs || {}).forEach(([k, v]) => node.setAttribute(k, v));
        if (text !== undefined) node.textContent = text;
        return node;
    }

    // Grouped bars: every incident type gets its own bar beside the others.
    const width = 520;
    const height = 230;
    const pad = { top: 16, right: 8, bottom: 30, left: 26 };
    const plotW = width - pad.left - pad.right;
    const plotH = height - pad.top - pad.bottom;

    const months = chart.labels.length;
    const kinds = chart.series.length;

    const maxValue = Math.max(
        1,
        ...chart.series.map((s) => Math.max(...s.counts))
    );
    const step = maxValue <= 5 ? 1 : Math.ceil(maxValue / 5);
    const top = Math.ceil(maxValue / step) * step;

    const root = svg("svg", {
        viewBox: `0 0 ${width} ${height}`,
        role: "img",
        "aria-label": "Bar chart of incident types per month",
        class: "incident-chart-svg",
    });

    // Grid lines + y labels
    for (let value = 0; value <= top; value += step) {
        const y = pad.top + plotH - (value / top) * plotH;

        root.appendChild(svg("line", {
            x1: pad.left, x2: width - pad.right, y1: y, y2: y,
            stroke: "#263140", "stroke-width": 1,
        }));

        root.appendChild(svg("text", {
            x: pad.left - 6, y: y + 3.5, "text-anchor": "end",
            fill: "#8f99a8", "font-size": 10,
        }, String(value)));
    }

    const slot = plotW / months;
    const barW = Math.min(16, (slot * 0.8) / kinds);
    const groupW = barW * kinds;

    chart.labels.forEach((label, i) => {
        const groupX = pad.left + slot * i + (slot - groupW) / 2;

        chart.series.forEach((series, k) => {
            const count = series.counts[i];
            const x = groupX + k * barW;
            const h = (count / top) * plotH;
            const y = pad.top + plotH - h;

            if (count > 0) {
                const rect = svg("rect", {
                    x: x + 0.5, y, width: Math.max(1, barW - 1), height: h,
                    fill: COLORS[series.type] || COLORS["Other"],
                    rx: 2,
                });

                rect.appendChild(svg("title", {}, `${label} — ${series.type}: ${count}`));
                root.appendChild(rect);

                root.appendChild(svg("text", {
                    x: x + barW / 2, y: y - 3, "text-anchor": "middle",
                    fill: "#e7eaf0", "font-size": 9, "font-weight": "bold",
                }, String(count)));
            }
        });

        root.appendChild(svg("text", {
            x: pad.left + slot * i + slot / 2, y: height - 10,
            "text-anchor": "middle", fill: "#aeb8c5", "font-size": 10,
        }, label));
    });

    holder.appendChild(root);

    // Legend (one dot per incident type, like a standard bar chart)
    const legend = document.createElement("div");
    legend.className = "incident-chart-legend";

    chart.series.forEach((series) => {
        const item = document.createElement("span");
        const swatch = document.createElement("i");
        swatch.style.background = COLORS[series.type] || COLORS["Other"];
        item.append(swatch, document.createTextNode(series.type));
        legend.appendChild(item);
    });

    holder.appendChild(legend);
})();


// ==========================================
// URL SCANNER — PREFILL FROM ?url=  (used by "Check it in the URL Scanner")
// ==========================================

(function () {
    const input = document.getElementById("url");

    if (!input) return;

    const prefill = new URLSearchParams(window.location.search).get("url");

    if (prefill) {
        input.value = prefill.slice(0, 2048);
        input.focus();
    }
})();


// ==========================================
// URL SCANNER — QR CODE PHOTO UPLOAD
// Everything runs in the browser; the photo is never uploaded.
// ==========================================

(function () {
    const scanForm = document.getElementById("scan-form");
    const urlInput = document.getElementById("url");
    const uploadBtn = document.getElementById("qr-upload-btn");
    const fileInput = document.getElementById("qr-file");
    const statusEl = document.getElementById("qr-status");

    if (!scanForm || !urlInput || !uploadBtn || !fileInput || !statusEl) return;

    const JSQR_SOURCES = [
        "https://cdnjs.cloudflare.com/ajax/libs/jsQR/1.4.0/jsQR.min.js",
        "https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.js",
    ];

    let jsQRPromise = null;
    let nativeDetector = null;

    if ("BarcodeDetector" in window) {
        try {
            nativeDetector = new window.BarcodeDetector({ formats: ["qr_code"] });
        } catch (error) {
            nativeDetector = null;
        }
    }

    function setStatus(message, kind) {
        statusEl.hidden = false;
        statusEl.className = "qr-status " + (kind || "");
        statusEl.textContent = message;
    }

    function loadJsQR() {
        if (window.jsQR) return Promise.resolve(window.jsQR);
        if (jsQRPromise) return jsQRPromise;

        jsQRPromise = new Promise(function (resolve, reject) {
            let index = 0;

            function next() {
                if (index >= JSQR_SOURCES.length) {
                    reject(new Error("The QR reader could not be loaded. Check your connection and try again."));
                    return;
                }

                const script = document.createElement("script");
                script.src = JSQR_SOURCES[index++];
                script.onload = function () {
                    window.jsQR ? resolve(window.jsQR) : next();
                };
                script.onerror = function () {
                    script.remove();
                    next();
                };
                document.head.appendChild(script);
            }

            next();
        });

        jsQRPromise.catch(function () { jsQRPromise = null; });
        return jsQRPromise;
    }

    // Try to read a QR code from a canvas. Returns the text or null.
    async function decodeCanvas(canvas) {
        if (nativeDetector) {
            try {
                const codes = await nativeDetector.detect(canvas);

                if (codes.length && codes[0].rawValue) {
                    return codes[0].rawValue;
                }
            } catch (error) {
                /* fall back to jsQR below */
            }
        }

        const jsQR = await loadJsQR();
        const context = canvas.getContext("2d", { willReadFrequently: true });
        const image = context.getImageData(0, 0, canvas.width, canvas.height);
        const code = jsQR(image.data, image.width, image.height, {
            inversionAttempts: "attemptBoth",
        });

        return code && code.data ? code.data : null;
    }

    function drawScaled(source, sourceW, sourceH, maxSide) {
        const scale = Math.min(1, maxSide / Math.max(sourceW, sourceH));
        const canvas = document.createElement("canvas");
        canvas.width = Math.max(1, Math.round(sourceW * scale));
        canvas.height = Math.max(1, Math.round(sourceH * scale));
        canvas.getContext("2d").drawImage(source, 0, 0, canvas.width, canvas.height);
        return canvas;
    }

    // What to do with the text found inside the QR code.
    function handleQrText(text) {
        const value = String(text).trim();

        if (!value) {
            setStatus("The QR code was empty.", "warn");
            return;
        }

        if (!isValidUrlInput(value) || value.length > 2048) {
            const preview = value.length > 80 ? value.slice(0, 80) + "…" : value;
            setStatus(
                "This QR code does not contain a web address, so nothing was scanned. It contains: " + preview,
                "warn"
            );
            return;
        }

        urlInput.value = value;
        setStatus("QR code found: " + value + " — analyzing it now…", "good");

        if (typeof scanForm.requestSubmit === "function") {
            scanForm.requestSubmit();
        } else {
            scanForm.dispatchEvent(new Event("submit", { cancelable: true }));
        }
    }

    uploadBtn.addEventListener("click", function () {
        fileInput.click();
    });

    fileInput.addEventListener("change", async function () {
        const file = fileInput.files && fileInput.files[0];
        fileInput.value = "";

        if (!file) return;

        if (!file.type.startsWith("image/")) {
            setStatus("Please choose an image file.", "warn");
            return;
        }

        setStatus("Reading QR code…");

        const objectUrl = URL.createObjectURL(file);

        try {
            const image = await new Promise(function (resolve, reject) {
                const img = new Image();
                img.onload = function () { resolve(img); };
                img.onerror = function () { reject(new Error("That image could not be opened.")); };
                img.src = objectUrl;
            });

            let found = null;

            // Large photos sometimes decode better when reduced in size.
            for (const side of [1600, 1000, 600]) {
                const canvas = drawScaled(image, image.naturalWidth, image.naturalHeight, side);
                found = await decodeCanvas(canvas);
                if (found) break;
            }

            if (found) {
                handleQrText(found);
            } else {
                setStatus(
                    "No QR code was found in that photo. Try a clearer, closer picture with the whole code visible.",
                    "warn"
                );
            }
        } catch (error) {
            setStatus(error.message || "Could not read that image.", "warn");
        } finally {
            URL.revokeObjectURL(objectUrl);
        }
    });
})();



// ==========================================
// SECURITY QUIZ (ADMIN) — OPTION CHECKS BEFORE SUBMITTING
// At least two options must be filled and the correct answer must be one
// of them. The correct-answer list only offers options that are filled in.
// ==========================================

(function () {
    const forms = Array.from(document.querySelectorAll("form")).filter(
        (form) => form.querySelector('select[name="correct_answer"]')
    );

    if (!forms.length) return;

    function filledLetters(form) {
        return ["A", "B", "C", "D"].filter((letter) => {
            const input = form.querySelector(`[name="option_${letter.toLowerCase()}"]`);
            return input && input.value.trim() !== "";
        });
    }

    function showError(form, message) {
        let box = form.querySelector(".quiz-form-error");

        if (!box) {
            box = document.createElement("p");
            box.className = "quiz-form-error";
            box.setAttribute("role", "alert");

            const submit = form.querySelector('button[type="submit"]');
            submit.parentNode.insertBefore(box, submit);
        }

        box.textContent = message;
    }

    function clearError(form) {
        const box = form.querySelector(".quiz-form-error");
        if (box) box.remove();
    }

    function syncForm(form) {
        const select = form.querySelector('select[name="correct_answer"]');
        const filled = filledLetters(form);

        Array.from(select.options).forEach((option) => {
            if (option.value) option.disabled = !filled.includes(option.value);
        });

        // The chosen correct answer was emptied: pick another valid one.
        if (select.value && !filled.includes(select.value)) {
            const hasPlaceholder = Array.from(select.options).some((o) => !o.value);
            select.value = hasPlaceholder ? "" : (filled[0] || select.value);
        }
    }

    forms.forEach((form) => {
        syncForm(form);

        form.addEventListener("input", function () {
            syncForm(form);
            clearError(form);
        });

        form.addEventListener("change", function () {
            clearError(form);
        });

        form.addEventListener("submit", function (event) {
            const filled = filledLetters(form);
            const select = form.querySelector('select[name="correct_answer"]');

            if (filled.length < 2) {
                event.preventDefault();
                showError(form, "Please fill in at least two answer options.");
                return;
            }

            if (!select.value || !filled.includes(select.value)) {
                event.preventDefault();
                showError(form, "Please choose a correct answer from the options you filled in.");
            }
        });
    });
})();
