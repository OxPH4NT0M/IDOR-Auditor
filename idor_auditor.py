# -*- coding: utf-8 -*-
"""
IDOR & Privilege Escalation Auditor - Burp Suite Extension
Author: 0xph4nt0m (Pair Programming Project)
Target Engine: Jython 2.7 / Burp Extender API

Functionality:
- Intercepts completed HTTP responses from Burp Proxy.
- Duplicates the request and substitutes the session headers/cookies with User B's token.
- Optionally strips authentication entirely to test for Missing Authentication.
- Asynchronously sends replayed requests so Burp Proxy traffic remains fast.
- Automatically compares response status codes, body lengths, and structural similarities.
- Categorizes findings as VULNERABLE (IDOR), SECURE, or ANOMALY with an interactive UI.
"""

from burp import IBurpExtender, IHttpListener, ITab, IMessageEditorController
from javax.swing import (
    JPanel, JLabel, JTextField, JButton, JCheckBox, JTable, JScrollPane,
    JSplitPane, JTabbedPane, SwingUtilities, BorderFactory, ListSelectionModel,
    JComboBox
)
from javax.swing.table import DefaultTableModel, DefaultTableCellRenderer
from javax.swing.event import ListSelectionListener
from java.awt import BorderLayout, FlowLayout, Dimension, Color, Font
from java.lang import Runnable
import threading
import re

# Extension Metadata
EXTENSION_NAME = "IDOR & Privilege Auditor"
VERSION = "1.0.0"

class BurpExtender(IBurpExtender, IHttpListener, ITab, IMessageEditorController):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        
        # Set Extension Name
        callbacks.setExtensionName(EXTENSION_NAME)
        
        # Audit storage
        self._audit_records = []
        self._record_lock = threading.Lock()
        self._selected_record = None
        self._request_counter = 0

        # Construct GUI
        self._init_ui()
        
        # Register Listener and Tab
        callbacks.registerHttpListener(self)
        callbacks.addSuiteTab(self)
        
        print("[+] {0} v{1} loaded successfully.".format(EXTENSION_NAME, VERSION))
        print("[+] Registered in Burp Suite Extender tabs.")

    # -------------------------------------------------------------
    # ITab Implementation
    # -------------------------------------------------------------
    def getTabCaption(self):
        return "IDOR Auditor"

    def getUiComponent(self):
        return self._main_panel

    # -------------------------------------------------------------
    # IMessageEditorController Implementation
    # -------------------------------------------------------------
    def getHttpService(self):
        if self._selected_record:
            return self._selected_record["http_service"]
        return None

    def getRequest(self):
        if self._selected_record:
            return self._selected_record["orig_request"]
        return None

    def getResponse(self):
        if self._selected_record:
            return self._selected_record["orig_response"]
        return None

    # -------------------------------------------------------------
    # UI Construction (Swing)
    # -------------------------------------------------------------
    def _init_ui(self):
        self._main_panel = JPanel(BorderLayout())

        # Top Control / Configuration Panel
        control_panel = JPanel(FlowLayout(FlowLayout.LEFT, 10, 8))
        control_panel.setBorder(BorderFactory.createTitledBorder("Audit Configuration & Target Roles"))

        # Enable / Disable Toggle
        self._enable_checkbox = JCheckBox("Enable IDOR Auditor", True)
        control_panel.add(self._enable_checkbox)

        # In-Scope Only Toggle
        self._in_scope_only = JCheckBox("In-Scope Only", True)
        control_panel.add(self._in_scope_only)

        # Also Test Unauthenticated
        self._test_unauth = JCheckBox("Test Unauthenticated", True)
        control_panel.add(self._test_unauth)

        # Attacker Header Input
        control_panel.add(JLabel("Attacker Auth Header / Cookie:"))
        self._auth_header_input = JTextField("Authorization: Bearer token_bob_456", 26)
        control_panel.add(self._auth_header_input)

        # Clear Table Button
        clear_btn = JButton("Clear Log", actionPerformed=self._clear_table)
        control_panel.add(clear_btn)

        self._main_panel.add(control_panel, BorderLayout.NORTH)

        # Center: Split Pane (Top: Table, Bottom: Request/Response Viewers)
        split_pane = JSplitPane(JSplitPane.VERTICAL_SPLIT)
        split_pane.setResizeWeight(0.45)

        # Table Model and JTable
        self._columns = ["#", "Method", "URL", "Orig Status", "Replay Status", "Orig Size", "Replay Size", "Verdict"]
        self._table_model = NonEditableTableModel(self._columns, 0)
        self._table = JTable(self._table_model)
        self._table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION)
        self._table.getSelectionModel().addListSelectionListener(TableRowSelectionHandler(self))

        # Custom Cell Renderer for Color-Coded Verdicts
        verdict_column = self._table.getColumnModel().getColumn(7)
        verdict_column.setCellRenderer(VerdictCellRenderer())

        table_scroll = JScrollPane(self._table)
        table_scroll.setPreferredSize(Dimension(800, 260))
        split_pane.setTopComponent(table_scroll)

        # Bottom Viewers: Tabbed Pane for Message Inspection
        bottom_tabs = JTabbedPane()

        # Original Message Viewers
        orig_split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT)
        orig_split.setResizeWeight(0.5)
        self._orig_req_viewer = self._callbacks.createMessageEditor(self, False)
        self._orig_res_viewer = self._callbacks.createMessageEditor(self, False)
        orig_split.setLeftComponent(self._orig_req_viewer.getComponent())
        orig_split.setRightComponent(self._orig_res_viewer.getComponent())
        bottom_tabs.addTab("Original Traffic (User A)", orig_split)

        # Replayed Message Viewers (User B)
        replay_split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT)
        replay_split.setResizeWeight(0.5)
        self._replay_req_viewer = self._callbacks.createMessageEditor(self, False)
        self._replay_res_viewer = self._callbacks.createMessageEditor(self, False)
        replay_split.setLeftComponent(self._replay_req_viewer.getComponent())
        replay_split.setRightComponent(self._replay_res_viewer.getComponent())
        bottom_tabs.addTab("Replayed Traffic (User B)", replay_split)

        # Unauthenticated Message Viewers
        unauth_split = JSplitPane(JSplitPane.HORIZONTAL_SPLIT)
        unauth_split.setResizeWeight(0.5)
        self._unauth_req_viewer = self._callbacks.createMessageEditor(self, False)
        self._unauth_res_viewer = self._callbacks.createMessageEditor(self, False)
        unauth_split.setLeftComponent(self._unauth_req_viewer.getComponent())
        unauth_split.setRightComponent(self._unauth_res_viewer.getComponent())
        bottom_tabs.addTab("Unauthenticated Replay", unauth_split)

        split_pane.setBottomComponent(bottom_tabs)
        self._main_panel.add(split_pane, BorderLayout.CENTER)

    def _clear_table(self, event):
        with self._record_lock:
            self._audit_records = []
            self._table_model.setRowCount(0)
            self._selected_record = None
            self._orig_req_viewer.setMessage("", False)
            self._orig_res_viewer.setMessage("", False)
            self._replay_req_viewer.setMessage("", False)
            self._replay_res_viewer.setMessage("", False)
            self._unauth_req_viewer.setMessage("", False)
            self._unauth_res_viewer.setMessage("", False)

    # -------------------------------------------------------------
    # IHttpListener Implementation
    # -------------------------------------------------------------
    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        # We only evaluate completed HTTP responses
        if messageIsRequest:
            return
        
        # Check if extension is enabled
        if not self._enable_checkbox.isSelected():
            return

        # Only process Proxy traffic by default
        if toolFlag != self._callbacks.TOOL_PROXY:
            return

        # Scope Check
        request_info = self._helpers.analyzeRequest(messageInfo)
        url = request_info.getUrl()
        
        if self._in_scope_only.isSelected() and not self._callbacks.isInScope(url):
            return

        # Static Asset Filter (ignore images, fonts, scripts, css)
        path = url.getPath().lower()
        if re.search(r"\.(css|js|png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot)$", path):
            return

        # Ignore OPTIONS and HEAD requests
        method = request_info.getMethod()
        if method.upper() in ["OPTIONS", "HEAD"]:
            return

        # Extract original response info
        orig_response_bytes = messageInfo.getResponse()
        if not orig_response_bytes:
            return
        
        orig_response_info = self._helpers.analyzeResponse(orig_response_bytes)
        orig_status = orig_response_info.getStatusCode()

        # We typically audit successful baseline requests (e.g., 200, 201, 204)
        if orig_status not in [200, 201, 204]:
            return

        # Dispatch async replay worker so Proxy traffic remains unaffected
        t = threading.Thread(
            target=self._run_differential_audit,
            args=(messageInfo, request_info, orig_response_info)
        )
        t.daemon = True
        t.start()

    # -------------------------------------------------------------
    # Differential Replay & Analysis Engine
    # -------------------------------------------------------------
    def _run_differential_audit(self, messageInfo, request_info, orig_response_info):
        try:
            http_service = messageInfo.getHttpService()
            orig_req_bytes = messageInfo.getRequest()
            orig_res_bytes = messageInfo.getResponse()

            url = request_info.getUrl().toString()
            method = request_info.getMethod()
            orig_status = orig_response_info.getStatusCode()
            orig_body_offset = orig_response_info.getBodyOffset()
            orig_body = orig_res_bytes[orig_body_offset:]
            orig_size = len(orig_body)

            # 1. Prepare Replay Request for User B
            attacker_header = self._auth_header_input.getText().strip()
            replay_req_bytes = self._mutate_request_headers(orig_req_bytes, attacker_header)

            # Send Replay Request
            replay_http_msg = self._callbacks.makeHttpRequest(http_service, replay_req_bytes)
            replay_res_bytes = replay_http_msg.getResponse()
            
            if not replay_res_bytes:
                return

            replay_response_info = self._helpers.analyzeResponse(replay_res_bytes)
            replay_status = replay_response_info.getStatusCode()
            replay_body_offset = replay_response_info.getBodyOffset()
            replay_body = replay_res_bytes[replay_body_offset:]
            replay_size = len(replay_body)

            # 2. Optional: Test Unauthenticated State
            unauth_req_bytes = None
            unauth_res_bytes = None
            unauth_status = None
            if self._test_unauth.isSelected():
                unauth_req_bytes = self._mutate_request_headers(orig_req_bytes, None)
                unauth_http_msg = self._callbacks.makeHttpRequest(http_service, unauth_req_bytes)
                unauth_res_bytes = unauth_http_msg.getResponse()
                if unauth_res_bytes:
                    unauth_info = self._helpers.analyzeResponse(unauth_res_bytes)
                    unauth_status = unauth_info.getStatusCode()

            # 3. Differential Heuristics Verdict
            verdict = self._evaluate_verdict(orig_status, orig_size, orig_body,
                                             replay_status, replay_size, replay_body,
                                             unauth_status)

            # 4. Save and Update UI
            with self._record_lock:
                self._request_counter += 1
                record_id = self._request_counter
                record = {
                    "id": record_id,
                    "http_service": http_service,
                    "url": url,
                    "method": method,
                    "orig_status": orig_status,
                    "replay_status": replay_status,
                    "orig_size": orig_size,
                    "replay_size": replay_size,
                    "verdict": verdict,
                    "orig_request": orig_req_bytes,
                    "orig_response": orig_res_bytes,
                    "replay_request": replay_req_bytes,
                    "replay_response": replay_res_bytes,
                    "unauth_request": unauth_req_bytes,
                    "unauth_response": unauth_res_bytes
                }
                self._audit_records.append(record)

            # Schedule UI Update on EDT
            SwingUtilities.invokeLater(TableUpdateRunner(self, record))

        except Exception as e:
            print("[-] Error during differential audit: " + str(e))

    def _mutate_request_headers(self, request_bytes, new_auth_header):
        """
        Strips existing Authorization and Cookie headers from the request,
        and optionally inserts the new authentication header.
        """
        req_info = self._helpers.analyzeRequest(request_bytes)
        headers = list(req_info.getHeaders())
        body_offset = req_info.getBodyOffset()
        body = request_bytes[body_offset:]

        filtered_headers = []
        for h in headers:
            h_lower = h.lower()
            # If new_auth_header specifies Authorization, strip existing Authorization
            if new_auth_header and new_auth_header.lower().startswith("authorization:") and h_lower.startswith("authorization:"):
                continue
            # If new_auth_header specifies Cookie, strip existing Cookie
            if new_auth_header and new_auth_header.lower().startswith("cookie:") and h_lower.startswith("cookie:"):
                continue
            # If unauthenticated check (new_auth_header is None), strip all auth markers
            if new_auth_header is None and (h_lower.startswith("authorization:") or h_lower.startswith("cookie:")):
                continue
            filtered_headers.append(h)

        if new_auth_header:
            filtered_headers.append(new_auth_header)

        return self._helpers.buildHttpMessage(filtered_headers, body)

    def _evaluate_verdict(self, orig_status, orig_size, orig_body,
                          replay_status, replay_size, replay_body, unauth_status):
        """
        Determines the security verdict based on response differential logic.
        """
        # Case 1: Unauthenticated request returned 200 OK -> Missing Authentication
        if unauth_status and unauth_status in [200, 201, 204]:
            return "UNAUTHENTICATED ACCESS"

        # Case 2: Replay returned 401 Unauthorized or 403 Forbidden -> Access Enforced
        if replay_status in [401, 403]:
            return "SECURE / ENFORCED"

        # Case 3: Replay returned 404 Not Found -> Possible Resource Isolation
        if replay_status == 404 and orig_status in [200, 201]:
            return "NOT FOUND (ISOLATED)"

        # Case 4: Both returned 200 OK -> Potential IDOR / Authorization Bypass
        if orig_status in [200, 201] and replay_status in [200, 201]:
            # Check length differential
            if orig_size == 0 and replay_size == 0:
                return "POTENTIAL IDOR (EMPTY)"
            
            size_diff = abs(orig_size - replay_size)
            max_size = max(orig_size, replay_size, 1)
            percentage_diff = float(size_diff) / float(max_size)

            # If payload length is within 10% similarity or identical
            if percentage_diff <= 0.10:
                # Direct match
                if orig_body == replay_body:
                    return "VULNERABLE (IDOR)"
                else:
                    return "VULNERABLE (HIGH CONFIDENCE)"
            else:
                return "ANOMALY (BODY DIFF)"

        # Case 5: Server 500 error
        if replay_status >= 500:
            return "SERVER ERROR (5xx)"

        return "UNKNOWN ({0})".format(replay_status)


# -------------------------------------------------------------
# Swing Helper Classes & Renderers
# -------------------------------------------------------------
class NonEditableTableModel(DefaultTableModel):
    def isCellEditable(self, row, column):
        return False


class TableRowSelectionHandler(ListSelectionListener):
    def __init__(self, extender):
        self._extender = extender

    def valueChanged(self, event):
        if event.getValueIsAdjusting():
            return
        
        table = self._extender._table
        selected_row = table.getSelectedRow()
        if selected_row == -1:
            return

        with self._extender._record_lock:
            if selected_row < len(self._extender._audit_records):
                record = self._extender._audit_records[selected_row]
                self._extender._selected_record = record
                
                # Update Message Viewers
                self._extender._orig_req_viewer.setMessage(record["orig_request"], True)
                self._extender._orig_res_viewer.setMessage(record["orig_response"], False)
                self._extender._replay_req_viewer.setMessage(record["replay_request"], True)
                self._extender._replay_res_viewer.setMessage(record["replay_response"], False)
                
                if record["unauth_request"]:
                    self._extender._unauth_req_viewer.setMessage(record["unauth_request"], True)
                else:
                    self._extender._unauth_req_viewer.setMessage("", True)

                if record["unauth_response"]:
                    self._extender._unauth_res_viewer.setMessage(record["unauth_response"], False)
                else:
                    self._extender._unauth_res_viewer.setMessage("", False)


class TableUpdateRunner(Runnable):
    def __init__(self, extender, record):
        self._extender = extender
        self._record = record

    def run(self):
        row = [
            self._record["id"],
            self._record["method"],
            self._record["url"],
            self._record["orig_status"],
            self._record["replay_status"],
            self._record["orig_size"],
            self._record["replay_size"],
            self._record["verdict"]
        ]
        self._extender._table_model.addRow(row)


class VerdictCellRenderer(DefaultTableCellRenderer):
    def getTableCellRendererComponent(self, table, value, isSelected, hasFocus, row, column):
        component = DefaultTableCellRenderer.getTableCellRendererComponent(
            self, table, value, isSelected, hasFocus, row, column
        )
        
        verdict = str(value)
        if not isSelected:
            if "VULNERABLE" in verdict or "UNAUTHENTICATED" in verdict:
                component.setBackground(Color(255, 205, 210)) # Soft Red
                component.setForeground(Color(183, 28, 28))   # Dark Red
                component.setFont(component.getFont().deriveFont(Font.BOLD))
            elif "SECURE" in verdict:
                component.setBackground(Color(200, 230, 201)) # Soft Green
                component.setForeground(Color(27, 94, 32))    # Dark Green
                component.setFont(component.getFont().deriveFont(Font.PLAIN))
            elif "ANOMALY" in verdict:
                component.setBackground(Color(255, 249, 196)) # Soft Yellow
                component.setForeground(Color(245, 127, 23))  # Dark Yellow
                component.setFont(component.getFont().deriveFont(Font.BOLD))
            else:
                component.setBackground(Color.WHITE)
                component.setForeground(Color.BLACK)
        
        return component
