
const API = "http://127.0.0.1:5000";

let threatChart;
let lastScanData = null;
let allHistory = [];


async function scanEmail() {

    const email = document.getElementById("emailInput").value.trim();
    const button = document.getElementById("scanButton");

    if (!email) {
        alert("Please enter email content first.");
        return;
    }

    button.disabled = true;
    document.getElementById("loading").classList.remove("hidden");

    try {

        const response = await fetch(`${API}/api/scan`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({ email })
        });

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "Scan failed");
        }

        displayResults(data);
        await loadDashboard();

    } catch (error) {

        alert("Error: " + error.message);

    } finally {

        button.disabled = false;
        document.getElementById("loading").classList.add("hidden");

    }
}


async function scanFile() {

    const input = document.getElementById("emailFile");
    const file = input.files[0];
    const button = document.querySelector(".upload-area button");

    if (!file) {
        alert("Please select an .eml file.");
        return;
    }

    if (!file.name.toLowerCase().endsWith(".eml")) {
        alert("Only .eml files are supported.");
        return;
    }

    if (file.size > 1024 * 1024) {
        alert("File size must not exceed 1 MB.");
        return;
    }

    const formData = new FormData();
    formData.append("file", file);

    button.disabled = true;
    document.getElementById("loading").classList.remove("hidden");

    try {

        const response = await fetch(`${API}/api/scan-file`, {
            method: "POST",
            body: formData
        });

        const contentType = response.headers.get("content-type") || "";

        if (!contentType.includes("application/json")) {
            throw new Error("Backend returned an invalid response.");
        }

        const data = await response.json();

        if (!response.ok) {
            throw new Error(data.error || "File analysis failed");
        }

        displayResults(data);
        await loadDashboard();

        alert("Email file analyzed successfully!");

    } catch (error) {

        console.error("File scan error:", error);
        alert("Error: " + error.message);

    } finally {

        button.disabled = false;
        document.getElementById("loading").classList.add("hidden");

    }
}


function displayResults(data) {

    lastScanData = data;

    document.getElementById("results").classList.remove("hidden");

    document.getElementById("riskScore").textContent = data.risk_score;

    document.getElementById("riskStatus").textContent = data.status;

    document.getElementById("riskStatus").className = data.status;

    document.getElementById("riskDescription").textContent =
        data.status === "PHISHING"
            ? "High-risk phishing indicators detected."
            : data.status === "SUSPICIOUS"
                ? "Potential threats require further investigation."
                : "No major phishing indicators detected.";

    const circle = document.querySelector(".risk-circle");

    const riskColor =
        data.status === "PHISHING" ? "#ff5666" :
        data.status === "SUSPICIOUS" ? "#ffbd4a" :
        "#35d695";

    circle.style.borderColor = riskColor;

    document.getElementById("riskStatus").style.color = riskColor;

    const reasons = document.getElementById("threatReasons");

    reasons.replaceChildren();

    if (!data.reasons || data.reasons.length === 0) {

        reasons.textContent = "No major threat indicators found.";

    } else {

        data.reasons.forEach(reason => {

            const item = document.createElement("div");
            item.className = "threat-item";

            const heading = document.createElement("strong");
            heading.textContent = reason.type || "Threat detected";

            const details = document.createElement("div");

            details.textContent = Array.isArray(reason.details)
                ? reason.details.join(", ")
                : reason.details || String(reason);

            item.append(heading, details);
            reasons.appendChild(item);

        });

    }

    const urls = document.getElementById("detectedUrls");

    urls.replaceChildren();

    if (!data.urls || data.urls.length === 0) {

        urls.textContent = "No URLs detected.";

    } else {

        data.urls.forEach(url => {

            const item = document.createElement("div");
            item.textContent = "⚠ " + url;
            urls.appendChild(item);

        });

    }

    document.getElementById("recommendation").textContent =
        data.recommendation || "Exercise caution when interacting with suspicious emails.";

    document.getElementById("results").scrollIntoView({
        behavior: "smooth"
    });

}


async function downloadReport() {

    if (!lastScanData) {
        alert("Please scan an email first.");
        return;
    }

    const button = document.querySelector(".download-button");

    button.disabled = true;
    button.textContent = "Generating PDF...";

    try {

        const response = await fetch(`${API}/api/report`, {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                status: lastScanData.status,
                risk_score: lastScanData.risk_score,
                reasons: lastScanData.reasons || [],
                urls: lastScanData.urls || [],
                recommendation: lastScanData.recommendation || ""
            })
        });

        if (!response.ok) {

            const errorData = await response.json();

            throw new Error(errorData.error || "PDF generation failed");

        }

        const blob = await response.blob();

        const url = window.URL.createObjectURL(blob);

        const link = document.createElement("a");

        link.href = url;
        link.download = "PhishGuard_AI_Report.pdf";

        document.body.appendChild(link);

        link.click();

        link.remove();

        window.URL.revokeObjectURL(url);

    } catch (error) {

        console.error("PDF download error:", error);

        alert("Error downloading report: " + error.message);

    } finally {

        button.disabled = false;
        button.textContent = "📄 Download Security Report";

    }

}


async function loadDashboard() {

    try {

        const response = await fetch(`${API}/api/history`);

        if (!response.ok) {
            throw new Error("Unable to load history");
        }

        allHistory = await response.json();

        const phishing = allHistory.filter(
            x => x.status === "PHISHING"
        ).length;

        const safe = allHistory.filter(
            x => x.status === "SAFE"
        ).length;

        const suspicious = allHistory.filter(
            x => x.status === "SUSPICIOUS"
        ).length;

        document.getElementById("totalScans").textContent =
            allHistory.length;

        document.getElementById("phishingCount").textContent =
            phishing;

        document.getElementById("safeCount").textContent =
            safe;

        document.getElementById("suspiciousCount").textContent =
            suspicious;

        filterHistory();

        updateChart(phishing, safe, suspicious);

    } catch (error) {

        console.error("Dashboard error:", error);

    }

}


function filterHistory() {

    const search = document
        .getElementById("searchHistory")
        .value.toLowerCase();

    const status = document
        .getElementById("statusFilter")
        .value;

    const filtered = allHistory.filter(item => {

        const matchesSearch =
            String(item.email || "").toLowerCase().includes(search);

        const matchesStatus =
            status === "ALL" || item.status === status;

        return matchesSearch && matchesStatus;

    });

    renderHistory(filtered);

}


function renderHistory(history) {

    const table = document.getElementById("historyTable");

    table.replaceChildren();

    if (history.length === 0) {

        const row = table.insertRow();
        const cell = row.insertCell();

        cell.colSpan = 5;
        cell.textContent = "No matching scan records found.";

        return;

    }

    history.forEach(item => {

        const row = table.insertRow();

        const values = [
            item.id,
            item.email,
            item.risk_score,
            item.status,
            item.created_at
        ];

        values.forEach((value, index) => {

            const cell = row.insertCell();

            if (index === 1) {

                const content = String(value || "");

                cell.textContent = content.length > 55
                    ? content.slice(0, 55) + "..."
                    : content;

            } else if (index === 3) {

                const badge = document.createElement("span");

                badge.className = `badge ${item.status}`;
                badge.textContent = item.status;

                cell.appendChild(badge);

            } else {

                cell.textContent = value ?? "";

            }

        });

    });

}


function exportCSV() {

    const search = document
        .getElementById("searchHistory")
        .value.toLowerCase();

    const status = document
        .getElementById("statusFilter")
        .value;

    const filtered = allHistory.filter(item => {

        return (
            String(item.email || "").toLowerCase().includes(search) &&
            (status === "ALL" || item.status === status)
        );

    });

    if (filtered.length === 0) {
        alert("No records available to export.");
        return;
    }

    function escapeCSV(value) {

        let text = String(value ?? "");

        if (/^[=+\-@\t\r]/.test(text)) {
            text = "'" + text;
        }

        return '"' + text.replace(/"/g, '""') + '"';

    }

    const headers = [
        "ID",
        "Email",
        "Risk Score",
        "Status",
        "Reasons",
        "Date"
    ];

    const rows = filtered.map(item => [
        item.id,
        item.email,
        item.risk_score,
        item.status,
        item.reasons,
        item.created_at
    ]);

    const csv = [
        headers,
        ...rows
    ].map(row =>
        row.map(escapeCSV).join(",")
    ).join("\r\n");

    const blob = new Blob(
        ["\uFEFF" + csv],
        { type: "text/csv;charset=utf-8;" }
    );

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");

    link.href = url;
    link.download = "PhishGuard_Scan_History.csv";

    document.body.appendChild(link);

    link.click();

    link.remove();

    URL.revokeObjectURL(url);

}


function updateChart(phishing, safe, suspicious) {

    const ctx = document.getElementById("threatChart");

    if (threatChart) {
        threatChart.destroy();
    }

    threatChart = new Chart(ctx, {

        type: "doughnut",

        data: {

            labels: ["Phishing", "Safe", "Suspicious"],

            datasets: [{

                data: [phishing, safe, suspicious],

                backgroundColor: [
                    "#ff5666",
                    "#35d695",
                    "#ffbd4a"
                ],

                borderWidth: 0

            }]

        },

        options: {

            responsive: true,
            maintainAspectRatio: false,

            plugins: {

                legend: {

                    position: "bottom",

                    labels: {
                        color: "#bdc9d9",
                        padding: 25
                    }

                }

            }

        }

    });

}


document.addEventListener("DOMContentLoaded", loadDashboard);
