let demoRunning = true;

async function loadOverview() {
    const res = await fetch("/api/overview");
    const data = await res.json();

    document.getElementById("totalTraffic").textContent = data.total_traffic;
    document.getElementById("attacksDetected").textContent = data.attacks_detected;
    document.getElementById("benignTraffic").textContent = data.benign_traffic;
    document.getElementById("blockedIps").textContent = data.blocked_ips;
    document.getElementById("avgDetectionTime").textContent = data.avg_detection_time + " ms";
}

async function loadHistory() {
    const res = await fetch("/api/history");
    const data = await res.json();

    const historyList = document.getElementById("historyList");
    historyList.innerHTML = "";

    data.history.forEach(item => {
        const li = document.createElement("li");
        li.textContent = item;
        historyList.appendChild(li);
    });
}

function addTrafficRow(event) {
    const table = document.getElementById("trafficTable");
    const row = document.createElement("tr");

    row.innerHTML = `
        <td>${event.timestamp}</td>
        <td>${event.source_ip}</td>
        <td>${event.destination_ip}</td>
        <td>${event.protocol}</td>
        <td>${event.packet_rate}</td>
        <td>${event.predicted_label}</td>
    `;

    table.prepend(row);

    while (table.rows.length > 10) {
        table.deleteRow(table.rows.length - 1);
    }
}

function updateAlert(event) {
    const alertBox = document.getElementById("alertBox");

    if (event.predicted_label === "DoS") {
        alertBox.className = "alert-box attack";
        alertBox.innerHTML = `
            <strong>Attack Detected</strong><br>
            Attack Type: ${event.attack_type}<br>
            Source IP: ${event.source_ip}<br>
            Severity: ${event.severity}<br>
            Confidence: ${event.confidence}<br>
            Detection Time: ${event.detection_time_ms} ms
        `;
    } else {
        alertBox.className = "alert-box normal";
        alertBox.innerHTML = `
            <strong>Normal Traffic</strong><br>
            Source IP: ${event.source_ip}<br>
            Protocol: ${event.protocol}<br>
            Detection Time: ${event.detection_time_ms} ms
        `;
    }
}

function updateDetails(event) {
    const detailsBox = document.getElementById("detailsBox");

    detailsBox.innerHTML = `
        <strong>Model:</strong> ${event.model}<br>
        <strong>Source IP:</strong> ${event.source_ip}<br>
        <strong>Destination IP:</strong> ${event.destination_ip}<br>
        <strong>Protocol:</strong> ${event.protocol}<br>
        <strong>Packet Rate:</strong> ${event.packet_rate}<br>
        <strong>Actual Label:</strong> ${event.actual_label}<br>
        <strong>Predicted Label:</strong> ${event.predicted_label}<br>
        <strong>Attack Type:</strong> ${event.attack_type}<br>
        <strong>Severity:</strong> ${event.severity}<br>
        <strong>Confidence:</strong> ${event.confidence}
    `;
}

function updateResponse(event) {
    const responseBox = document.getElementById("responseBox");

    responseBox.innerHTML = `
        <strong>Response Status:</strong> ${event.response_status}<br>
        <strong>Action:</strong> ${event.predicted_label === "DoS" ? "Block Source IP" : "Allow Traffic"}<br>
        <strong>Detection Time:</strong> ${event.detection_time_ms} ms
    `;
}

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

function getRealisticDelay(event) {
    if (event.predicted_label === "DoS") {
        return 5000 + Math.floor(Math.random() * 2000); // 5s to 7s
    }
    return 1800 + Math.floor(Math.random() * 1200); // 1.8s to 3s
}

async function streamLoop() {
    while (demoRunning) {
        const res = await fetch("/api/next");
        const data = await res.json();

        if (data.done) {
            break;
        }

        const event = data.event;

        addTrafficRow(event);
        updateAlert(event);
        updateDetails(event);
        updateResponse(event);

        await loadOverview();
        await loadHistory();

        const delay = getRealisticDelay(event);
        await sleep(delay);
    }
}

window.onload = async function () {
    await fetch("/api/reset");
    document.getElementById("trafficTable").innerHTML = "";
    document.getElementById("historyList").innerHTML = "";
    await loadOverview();
    await loadHistory();
    streamLoop();
};