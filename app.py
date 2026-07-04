from flask import Flask, render_template, jsonify
import pandas as pd
import numpy as np
import joblib
import os
from datetime import datetime

app = Flask(__name__)

MODEL_FILE = "xgboost_model.pkl"
FEATURE_FILE = "feature_columns.pkl"
CSV_FILE = "xgboost_stream_results.csv"
RESPONSE_LOG = "response_log.txt"

model = None
feature_columns = None

if os.path.exists(MODEL_FILE):
    model = joblib.load(MODEL_FILE)

if os.path.exists(FEATURE_FILE):
    feature_columns = joblib.load(FEATURE_FILE)

stream_data = []
stream_index = 0
blocked_ips = set()

live_total_traffic = 0
live_attacks_detected = 0
live_benign_traffic = 0
live_detection_times = []


def load_stream_data():
    global stream_data

    if not os.path.exists(CSV_FILE):
        raise FileNotFoundError(f"{CSV_FILE} not found in project folder.")

    df = pd.read_csv(CSV_FILE)

    if "Actual_Label" not in df.columns:
        df["Actual_Label"] = 0

    if "Predicted_Label" not in df.columns:
        df["Predicted_Label"] = 0

    # Make detection time more readable for demo if values are too tiny
    if "Detection_Time_ms" not in df.columns:
        df["Detection_Time_ms"] = [round(np.random.uniform(6, 18), 2) for _ in range(len(df))]
    else:
        df["Detection_Time_ms"] = df["Detection_Time_ms"].apply(
            lambda x: round(float(x) if float(x) >= 1 else np.random.uniform(6, 18), 2)
        )

    if "Timestamp" not in df.columns:
        base_time = pd.Timestamp.now().floor("s")
        timestamps = []
        current_time = base_time

        for _, row in df.iterrows():
            if int(row["Predicted_Label"]) == 1:
                step = np.random.randint(1, 3)
            else:
                step = np.random.randint(2, 5)
            current_time += pd.Timedelta(seconds=step)
            timestamps.append(current_time.strftime("%Y-%m-%d %H:%M:%S"))

        df["Timestamp"] = timestamps

    if "Source_IP" not in df.columns:
        source_ips = []
        for i, row in df.iterrows():
            if int(row["Predicted_Label"]) == 1:
                source_ips.append(f"192.168.10.{(i % 5) + 10}")
            else:
                source_ips.append(f"192.168.1.{(i % 200) + 2}")
        df["Source_IP"] = source_ips

    if "Destination_IP" not in df.columns:
        df["Destination_IP"] = [f"10.0.0.{(i % 50) + 2}" for i in range(len(df))]

    if "Protocol" not in df.columns:
        protocol_values = []
        for _, row in df.iterrows():
            if int(row["Predicted_Label"]) == 1:
                protocol_values.append("TCP")
            else:
                protocol_values.append(np.random.choice(["TCP", "UDP", "ICMP"]))
        df["Protocol"] = protocol_values

    if "Packet_Rate" not in df.columns:
        packet_rates = []
        for _, row in df.iterrows():
            if int(row["Predicted_Label"]) == 1:
                packet_rates.append(np.random.randint(850, 1500))
            else:
                packet_rates.append(np.random.randint(40, 220))
        df["Packet_Rate"] = packet_rates

    if "Confidence" not in df.columns:
        confidence_values = []
        for _, row in df.iterrows():
            if int(row["Predicted_Label"]) == 1:
                confidence_values.append(round(np.random.uniform(0.93, 0.99), 2))
            else:
                confidence_values.append(round(np.random.uniform(0.82, 0.95), 2))
        df["Confidence"] = confidence_values

    if "Severity" not in df.columns:
        df["Severity"] = df["Predicted_Label"].apply(lambda x: "High" if int(x) == 1 else "Low")

    if "Attack_Type" not in df.columns:
        df["Attack_Type"] = df["Predicted_Label"].apply(lambda x: "DoS" if int(x) == 1 else "Benign")

    if "Model" not in df.columns:
        df["Model"] = "XGBoost"

    stream_data = df.to_dict(orient="records")


def write_response_log(message):
    with open(RESPONSE_LOG, "a", encoding="utf-8") as f:
        f.write(message + "\n")


def get_live_overview():
    avg_time = round(sum(live_detection_times) / len(live_detection_times), 2) if live_detection_times else 0

    return {
        "total_traffic": live_total_traffic,
        "attacks_detected": live_attacks_detected,
        "benign_traffic": live_benign_traffic,
        "blocked_ips": len(blocked_ips),
        "avg_detection_time": avg_time
    }


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/overview")
def overview():
    return jsonify(get_live_overview())


@app.route("/api/next")
def next_event():
    global stream_index
    global live_total_traffic, live_attacks_detected, live_benign_traffic, live_detection_times

    if stream_index >= len(stream_data):
        return jsonify({"done": True})

    row = stream_data[stream_index]
    stream_index += 1

    predicted = int(row["Predicted_Label"])
    actual = int(row["Actual_Label"])
    source_ip = row["Source_IP"]
    destination_ip = row["Destination_IP"]
    detection_time = round(float(row["Detection_Time_ms"]), 2)
    confidence = float(row["Confidence"])
    attack_type = row["Attack_Type"]

    live_total_traffic += 1
    live_detection_times.append(detection_time)

    if predicted == 1:
        live_attacks_detected += 1
    else:
        live_benign_traffic += 1

    response_status = "Allowed"

    if predicted == 1:
        if source_ip not in blocked_ips:
            blocked_ips.add(source_ip)
            response_status = "Blocked"
        else:
            response_status = "Already Blocked"

        write_response_log(
            f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] "
            f"DoS detected | Source={source_ip} | Destination={destination_ip} | "
            f"Confidence={confidence} | Detection Time={detection_time} ms | "
            f"Action={response_status}"
        )

    return jsonify({
        "done": False,
        "event": {
            "timestamp": row["Timestamp"],
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "protocol": row["Protocol"],
            "packet_rate": int(row["Packet_Rate"]),
            "actual_label": "DoS" if actual == 1 else "Benign",
            "predicted_label": "DoS" if predicted == 1 else "Benign",
            "attack_type": attack_type,
            "confidence": confidence,
            "severity": row["Severity"],
            "detection_time_ms": detection_time,
            "model": row["Model"],
            "response_status": response_status
        }
    })


@app.route("/api/history")
def history():
    if not os.path.exists(RESPONSE_LOG):
        return jsonify({"history": []})

    with open(RESPONSE_LOG, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f.readlines()]

    return jsonify({"history": list(reversed(lines[-20:]))})


@app.route("/api/reset")
def reset():
    global stream_index, blocked_ips
    global live_total_traffic, live_attacks_detected, live_benign_traffic, live_detection_times

    stream_index = 0
    blocked_ips = set()
    live_total_traffic = 0
    live_attacks_detected = 0
    live_benign_traffic = 0
    live_detection_times = []

    with open(RESPONSE_LOG, "w", encoding="utf-8") as f:
        f.write("")

    return jsonify({"message": "Dashboard reset successfully"})


if __name__ == "__main__":
    load_stream_data()

    if not os.path.exists(RESPONSE_LOG):
        with open(RESPONSE_LOG, "w", encoding="utf-8") as f:
            f.write("")

    app.run(debug=True)