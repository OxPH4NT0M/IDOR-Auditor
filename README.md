# IDOR & Privilege Escalation Auditor (Burp Suite Extension)

A custom security auditing extension for **Burp Suite Community Edition** built to automate the detection of **Insecure Direct Object References (IDOR / BOLA)** and **Privilege Escalation** vulnerabilities.

---

## 🎯 Project Overview & Theory

Broken Access Control (OWASP Top 10 A01:2021 / API1:2023) occurs when an application receives user-supplied input to retrieve objects without verifying whether the requesting user actually owns or is permitted to view that object.

### How the Auditor Works:
1. **Passive Interception**: Hooks into Burp Suite's Proxy engine via `IHttpListener`. When you browse a target web application as **User A** (Baseline / Victim / High-Privilege), the extension intercepts completed HTTP responses.
2. **Session Mutation**: Clones the request, strips User A's session markers, and injects **User B**'s authentication credentials (`Authorization: Bearer <bob-token>` or `Cookie: session=<bob-cookie>`).
3. **Unauthenticated Check**: Clones the request a second time with **all** authentication headers removed to verify if the endpoint is accidentally public.
4. **Asynchronous Dispatch**: Dispatches the mutated requests using a background thread pool so your manual browsing experience in Burp is never stalled.
5. **Differential Response Analysis**:
   - **`VULNERABLE (IDOR)`**: Original returns `200 OK` and User B's replay returns `200 OK` with identical or near-identical body size (<10% diff).
   - **`SECURE / ENFORCED`**: Original returns `200 OK` and User B's replay returns `401 Unauthorized` or `403 Forbidden`.
   - **`UNAUTHENTICATED ACCESS`**: Endpoint accessible with zero authentication credentials.
   - **`ANOMALY (BODY DIFF)`**: Both return `200 OK`, but response bodies differ substantially (requires manual inspection).

---

## 📁 Repository Structure

```
.
├── idor_auditor.py              # Main Burp Suite Python (Jython) extension
├── test_bench/
│   ├── app.py                   # Multi-tenant FastAPI application (Mock Target)
│   ├── requirements.txt         # FastAPI & Uvicorn dependencies
│   └── test_api.py              # Automated test suite
└── README.md                    # This documentation guide
```

---

## 🚀 Step-by-Step Setup Guide

### Step 1: Configure Jython in Burp Suite
1. Open **Burp Suite Community Edition**.
2. Navigate to **Extensions** tab -> **Extension Settings** sub-tab.
3. Scroll down to the **Python Environment** section.
4. Click **Select file...** under *Location of Jython standalone JAR*.
5. Download [`jython-standalone-2.7.3.jar`](https://repo1.maven.org/maven2/org/python/jython-standalone/2.7.3/jython-standalone-2.7.3.jar) from Maven Central (it isn't bundled in this repo) and select it.

### Step 2: Load the Extension into Burp Suite
1. In Burp Suite, navigate to **Extensions** -> **Installed**.
2. Click the **Add** button.
3. In the dialog:
   - **Extension type**: Select `Python`.
   - **Extension file**: Browse and select `idor_auditor.py`.
4. Click **Next**.
5. Verify the *Output* tab displays:
   ```
   [+] IDOR & Privilege Auditor v1.0.0 loaded successfully.
   [+] Registered in Burp Suite Extender tabs.
   ```
6. Click **Close**. You will now see a new top-level tab named **IDOR Auditor**.

---

## 🧪 Running the Local Vulnerable Test Bench

The repository includes a lightweight, multi-tenant FastAPI test bench to safely practice and verify the extension.

### User Roles in the Test Bench:
* **Alice** (Baseline User / ID 101): `Authorization: Bearer token_alice_123`
* **Bob** (Attacker User / ID 102): `Authorization: Bearer token_bob_456`
* **Admin** (Administrator / ID 999): `Authorization: Bearer token_admin_999`

### Start the Server:
Run the following commands in your terminal:
```bash
cd IDOR-Auditor
python3 -m venv test_bench/.venv
./test_bench/.venv/bin/pip install -r test_bench/requirements.txt
./test_bench/.venv/bin/uvicorn test_bench.app:app --host 127.0.0.1 --port 8000 --reload
```

Open `http://127.0.0.1:8000/` in your browser to view the interactive lab dashboard.

---

## 🔍 Executing the Audit Walkthrough

1. **Configure the Extension**:
   - In Burp Suite, click the **IDOR Auditor** tab.
   - Verify that **Enable IDOR Auditor** and **Test Unauthenticated** are checked.
   - Set **Attacker Auth Header / Cookie** to:
     ```
     Authorization: Bearer token_bob_456
     ```
   - If testing without scope limits, uncheck **In-Scope Only** (or add `http://127.0.0.1:8000` to Burp's Target Scope).

2. **Send Test Requests as Alice**:
   - Launch Burp's built-in browser (**Proxy** -> **Open browser**).
   - In Burp's Repeater or Browser, issue requests with Alice's header:
     ```http
     GET /api/v1/profile/101 HTTP/1.1
     Host: 127.0.0.1:8000
     Authorization: Bearer token_alice_123
     ```
   - **Observation in IDOR Auditor**:
     The row appears highlighted in **RED** with verdict **`VULNERABLE (IDOR)`**. Bob's replay succeeded with `200 OK` and returned Alice's private bio!

3. **Test the Protected Endpoint**:
   - Issue request for Alice's secure profile:
     ```http
     GET /api/v1/secure/profile/101 HTTP/1.1
     Host: 127.0.0.1:8000
     Authorization: Bearer token_alice_123
     ```
   - **Observation in IDOR Auditor**:
     The row appears highlighted in **GREEN** with verdict **`SECURE / ENFORCED`**. The original request returned `200 OK`, while Bob's replay was rejected with `403 Forbidden`.

4. **Inspect Traffic**:
   - Click on any row in the **IDOR Auditor** table.
   - The lower pane will split into tabs:
     - **Original Traffic (User A)**: Shows Alice's request and 200 response.
     - **Replayed Traffic (User B)**: Shows Bob's mutated request and 200/403 response.
     - **Unauthenticated Replay**: Shows the stripped request.

---

## 🛠️ Automated Unit Tests
To run automated verification on the test bench logic:
```bash
./test_bench/.venv/bin/python -m unittest test_bench/test_api.py
```

---

## ⚖️ Ethical Use

Only run this extension against applications you own or are explicitly authorized to test. The bundled test bench is intentionally vulnerable and binds to `127.0.0.1`; don't expose it to a network.

## License

MIT, see [LICENSE](LICENSE).
