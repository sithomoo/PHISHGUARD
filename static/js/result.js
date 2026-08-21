/* Result-page behavior. The server is the single source of truth for risk. */
(function () {
    "use strict";

    function updateTime() {
        const now = new Date();
        const timeElement = document.getElementById("currentTime");
        const dateElement = document.getElementById("currentDate");
        if (timeElement) {
            timeElement.textContent = now.toLocaleTimeString([], {
                hour: "2-digit",
                minute: "2-digit"
            });
        }
        if (dateElement) {
            dateElement.textContent = now.toLocaleDateString([], {
                month: "short",
                day: "numeric",
                year: "numeric"
            });
        }
    }

    function closePanels() {
        ["notificationPanel", "profilePanel"].forEach(function (id) {
            const panel = document.getElementById(id);
            if (panel) panel.classList.remove("show");
        });
    }

    updateTime();
    window.setInterval(updateTime, 1000);

    const notificationButton = document.getElementById("notificationButton");
    const notificationPanel = document.getElementById("notificationPanel");
    const clearNotifications = document.getElementById("clearNotifications");
    const profileButton = document.getElementById("profileButton");
    const profilePanel = document.getElementById("profilePanel");

    if (notificationButton && notificationPanel) {
        notificationButton.addEventListener("click", function (event) {
            event.stopPropagation();
            notificationPanel.classList.toggle("show");
            if (profilePanel) profilePanel.classList.remove("show");
        });
    }

    if (profileButton && profilePanel) {
        profileButton.addEventListener("click", function (event) {
            event.stopPropagation();
            profilePanel.classList.toggle("show");
            if (notificationPanel) notificationPanel.classList.remove("show");
        });
    }

    if (clearNotifications && notificationPanel) {
        clearNotifications.addEventListener("click", function () {
            notificationPanel.querySelectorAll(".notification-item").forEach(function (item) {
                item.hidden = true;
            });
            const count = document.querySelector(".notification-count");
            if (count) count.textContent = "0";
        });
    }

    document.addEventListener("click", closePanels);

    const scoreElement = document.getElementById("riskScore");
    const badge = document.getElementById("riskBadge");
    const title = document.getElementById("riskTitle");
    if (!scoreElement || !badge || !title) return;

    const score = Number.parseFloat(scoreElement.textContent.replace("%", "").trim());
    if (!Number.isFinite(score)) return;

    // Match the backend semantics: larger scores mean greater risk.
    if (score >= 80) {
        badge.textContent = "CRITICAL RISK";
        badge.dataset.severity = "critical";
        title.textContent = "Strong phishing warning signs detected";
    } else if (score >= 60) {
        badge.textContent = "HIGH RISK";
        badge.dataset.severity = "high";
        title.textContent = "Important warning signs detected";
    } else if (score >= 35) {
        badge.textContent = "SUSPICIOUS";
        badge.dataset.severity = "medium";
        title.textContent = "Website requires caution";
    } else if (score > 0) {
        badge.textContent = "LOW RISK";
        badge.dataset.severity = "low";
        title.textContent = "A small number of warning signs were detected";
    } else {
        badge.textContent = "LIKELY SAFE";
        badge.dataset.severity = "safe";
        title.textContent = "No major warning signs were detected";
    }
})();
