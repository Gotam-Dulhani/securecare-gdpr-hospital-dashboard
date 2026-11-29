"""
app.py -- SecureCare: GDPR-Compliant Hospital Management Dashboard
Information Security (CS-3002), Assignment #4

Run:
    streamlit run hospital_system/app.py

Core requirements:
  Confidentiality -> PBKDF2 hashing, Fernet encryption, masking, RBAC, login
  Integrity       -> CHECK/FK constraints, validation, timestamped audit log
  Availability    -> cached DB, try/except, CSV backup, uptime / last-sync footer
Bonus (assignment listed):
  Fernet decrypt, activity graphs, consent banner, retention timer
"""

import os
import sys
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pandas as pd
import streamlit as st

from audit import (
    action_breakdown,
    activity_by_day,
    get_logs,
    last_sync,
    log_action,
)
from db import DB_PATH, get_connection, init_db
from security import anonymize_record, decrypt_value, verify_password

START_TIME = time.time()

st.set_page_config(page_title="SecureCare", page_icon="🏥", layout="wide")

CSS = """
<style>
  .block-container { padding-top: 1.1rem; max-width: 1500px; }
  .pill {
    display: inline-block; padding: 4px 12px; border-radius: 999px;
    background: rgba(59, 130, 246, .24); color: #bfdbfe;
    font-size: 11px; font-weight: 800; letter-spacing: .4px;
  }
  div[data-testid="stTabs"] button { font-weight: 600; }
  div[data-testid="InputInstructions"] { display: none !important; }
  footer { visibility: hidden; }
</style>
"""
st.markdown(CSS, unsafe_allow_html=True)


@st.cache_resource(show_spinner=False)
def _bootstrap() -> None:
    init_db()


_bootstrap()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def read_df(sql: str, params: tuple = ()) -> pd.DataFrame:
    with get_connection() as conn:
        return pd.read_sql_query(sql, conn, params=params)


def write(sql: str, params: tuple = ()) -> bool:
    try:
        with get_connection() as conn:
            conn.execute(sql, params)
            conn.commit()
        return True
    except Exception as exc:
        st.error(f"Database error: {exc}")
        return False


# ---------------------------------------------------------------------------
# Login
# ---------------------------------------------------------------------------
def login_page() -> None:
    st.markdown("<div style='height:20vh'></div>", unsafe_allow_html=True)
    left, middle, right = st.columns([1, 1.15, 1])
    with middle:
        with st.container(border=True):
            st.markdown(
                "<div style='height:4px;border-radius:6px;margin-bottom:20px;"
                "background:linear-gradient(90deg,#3b82f6,#22c55e)'></div>",
                unsafe_allow_html=True,
            )
            st.markdown(
                "<h2 style='text-align:center;margin:0'>🏥 SecureCare</h2>",
                unsafe_allow_html=True,
            )
            st.markdown(
                "<p style='text-align:center;opacity:.7;margin:4px 0 20px'>"
                "GDPR-compliant patient records</p>",
                unsafe_allow_html=True,
            )

            with st.form("login_form", border=False, enter_to_submit=True):
                username = st.text_input("Username", placeholder="Enter username")
                password = st.text_input("Password", type="password", placeholder="Enter password")
                submitted = st.form_submit_button("Sign in", type="primary",
                                                  width="stretch")

            if submitted:
                try:
                    with get_connection() as conn:
                        row = conn.execute(
                            "SELECT user_id, username, role, password_hash, salt "
                            "FROM users WHERE username = ?", (username,)
                        ).fetchone()
                    if row and verify_password(password, row["password_hash"],
                                               row["salt"]):
                        user = {"user_id": row["user_id"],
                                "username": row["username"], "role": row["role"]}
                        st.session_state.user = user
                        log_action(user, "login", f"Authenticated as {user['role']}")
                        st.rerun()
                    else:
                        log_action({"user_id": None, "role": "unknown"},
                                   "failed_login", f"username='{username}'")
                        st.error("Invalid username or password.")
                except Exception as exc:
                    st.error(f"Authentication unavailable: {exc}")

            st.markdown(
                "<p style='text-align:center;font-size:12px;opacity:.72;"
                "margin:14px 0 0;line-height:1.9'>Demo logins<br/>"
                "<code>admin / admin123</code> &nbsp;·&nbsp; "
                "<code>Dr. Bob / doc123</code><br/>"
                "<code>Alice_recep / rec123</code></p>",
                unsafe_allow_html=True,
            )


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------
def sidebar(user: dict) -> None:
    st.sidebar.markdown(f"### 👤 {user['username']}")
    st.sidebar.markdown(f'<span class="pill">{user["role"].upper()}</span>',
                        unsafe_allow_html=True)

    st.sidebar.divider()
    st.sidebar.markdown("**GDPR consent**")
    if not st.session_state.get("consent_given"):
        st.sidebar.caption("Data is processed for patient care only (Art. 5/6).")
        if st.sidebar.button("I consent", key="consent_btn",
                             type="primary", width="stretch"):
            st.session_state.consent_given = True
            log_action(user, "consent", "Acknowledged GDPR processing notice")
            st.rerun()
    else:
        st.sidebar.success("Consent recorded")

    st.sidebar.divider()
    if st.sidebar.button("Logout", key="logout_btn", width="stretch"):
        log_action(user, "logout", "Session ended")
        st.session_state.clear()
        st.rerun()
    st.sidebar.markdown(
        "<div style='text-align:center;margin-top:10px;padding:8px 0;"
        "font-size:11px;letter-spacing:.4px;opacity:.72'>"
        "Created by <span style='font-weight:700;color:#60a5fa'>"
        "Gotam Dulhani</span></div>",
        unsafe_allow_html=True,
    )


# ---------------------------------------------------------------------------
# Overview (required metrics + bonus activity graphs)
# ---------------------------------------------------------------------------
def render_overview() -> None:
    try:
        s = read_df(
            "SELECT COUNT(*) total, SUM(is_anonymized) anon, "
            "SUM(consent) consents FROM patients").iloc[0]
        events = read_df("SELECT COUNT(*) n FROM logs").iloc[0]["n"]
    except Exception as exc:
        st.error(f"Could not load overview: {exc}")
        return

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Patients", int(s["total"]))
    c2.metric("Anonymised", int(s["anon"] or 0))
    c3.metric("Consents", int(s["consents"] or 0))
    c4.metric("Audit events", int(events))

    st.markdown("#### CIA triad")
    a, b, c = st.columns(3)
    for col, title, body in zip(
        (a, b, c),
        ("Confidentiality", "Integrity", "Availability"),
        ("PBKDF2 hashes · Fernet encryption · masking · RBAC",
         "CHECK/FK constraints · validation · audit trail",
         "Cached DB · error handling · CSV backup · uptime footer"),
    ):
        with col.container(border=True):
            st.markdown(f"**{title}**")
            st.caption(body)

    with st.container(border=True):
        st.markdown("#### 📈 Activity (from audit log)")
        left, right = st.columns(2)
        with left:
            st.caption("Events per day")
            st.bar_chart(activity_by_day().set_index("day"), height=210)
        with right:
            st.caption("Events by action")
            st.bar_chart(action_breakdown().set_index("action"), height=210)


# ---------------------------------------------------------------------------
# Raw records (Admin only)
# ---------------------------------------------------------------------------
def render_raw(user: dict) -> None:
    st.warning("Raw data is visible to Admin only. Decryption is audited.")
    try:
        df = read_df(
            "SELECT patient_id, name, contact, diagnosis, is_anonymized, "
            "consent, date_added FROM patients ORDER BY patient_id")
        st.dataframe(df, width="stretch", hide_index=True)

        with st.expander("Decrypt a record (Fernet, bonus)"):
            pid = st.selectbox("Patient ID", df["patient_id"].tolist(), key="dec_pid")
            if st.button("Reveal original values", key="dec_btn"):
                row = read_df(
                    "SELECT encrypted_name, encrypted_contact, encrypted_diagnosis "
                    "FROM patients WHERE patient_id = ?", (pid,)).iloc[0]
                try:
                    revealed = pd.DataFrame({
                        "Field": ["Name", "Contact", "Diagnosis"],
                        "Value": [decrypt_value(row["encrypted_name"]),
                                  decrypt_value(row["encrypted_contact"]),
                                  decrypt_value(row["encrypted_diagnosis"])],
                    })
                    log_action(user, "decrypt", f"patient_id={pid}")
                    st.dataframe(revealed, hide_index=True,
                                 width="stretch")
                except Exception as exc:
                    st.error(f"Not encrypted or key mismatch: {exc}")
    except Exception as exc:
        st.error(f"Could not load records: {exc}")


# ---------------------------------------------------------------------------
# Anonymised records (Admin + Doctor)
# ---------------------------------------------------------------------------
def render_anon(user: dict) -> None:
    st.info("Masked / pseudonymised view (GDPR Art. 4(5)). No direct identifiers.")
    try:
        df = read_df(
            "SELECT patient_id, anonymized_name, anonymized_contact, "
            "anonymized_diagnosis, is_anonymized, consent, date_added "
            "FROM patients ORDER BY patient_id")
        for col in ("anonymized_name", "anonymized_contact", "anonymized_diagnosis"):
            df[col] = df[col].fillna("PENDING")
        log_action(user, "view", "anonymized patient list")
        st.dataframe(df, width="stretch", hide_index=True)
        st.download_button("Download anonymised CSV",
                           df.to_csv(index=False).encode("utf-8"),
                           "patients_anonymized.csv", "text/csv", key="dl_anon")
    except Exception as exc:
        st.error(f"Could not load records: {exc}")


# ---------------------------------------------------------------------------
# Records router
# ---------------------------------------------------------------------------
def render_records(user: dict) -> None:
    if user["role"] == "admin":
        tabs = st.tabs(["Raw (Admin only)", "Anonymised"])
        with tabs[0]:
            render_raw(user)
        with tabs[1]:
            render_anon(user)
    elif user["role"] == "doctor":
        render_anon(user)
    else:
        render_manage(user)


# ---------------------------------------------------------------------------
# Anonymise action (Admin only)
# ---------------------------------------------------------------------------
def render_anonymize(user: dict) -> None:
    st.caption("Only patients with recorded consent are processed (Art. 6).")
    try:
        pending = read_df(
            "SELECT patient_id, name, contact, diagnosis FROM patients "
            "WHERE consent = 1 AND is_anonymized = 0 ORDER BY patient_id")
        st.dataframe(pending, hide_index=True, width="stretch")

        if pending.empty:
            st.success("All consented records are already anonymised.")
            return

        preview = anonymize_record(
            int(pending.iloc[0]["patient_id"]), pending.iloc[0]["name"],
            pending.iloc[0]["contact"], pending.iloc[0]["diagnosis"])
        st.caption(f"Preview: `{preview['anonymized_name']}` · "
                   f"`{preview['anonymized_contact']}` · "
                   f"`{preview['anonymized_diagnosis']}`")

        if st.button("Anonymize consented records", key="anon_go",
                     type="primary", width="stretch"):
            done = 0
            for _, r in pending.iterrows():
                v = anonymize_record(int(r["patient_id"]), r["name"],
                                     r["contact"], r["diagnosis"])
                done += int(write(
                    "UPDATE patients SET anonymized_name=?, anonymized_contact=?, "
                    "anonymized_diagnosis=?, encrypted_name=?, encrypted_contact=?, "
                    "encrypted_diagnosis=?, is_anonymized=1 WHERE patient_id=?",
                    (v["anonymized_name"], v["anonymized_contact"],
                     v["anonymized_diagnosis"], v["encrypted_name"],
                     v["encrypted_contact"], v["encrypted_diagnosis"],
                     int(r["patient_id"]))))
            log_action(user, "anonymization",
                       f"masked + Fernet-encrypted {done} consented record(s)")
            st.success(f"{done} record(s) anonymised. Audit trail updated.")
            st.rerun()
    except Exception as exc:
        st.error(f"Anonymisation failed: {exc}")


# ---------------------------------------------------------------------------
# Integrity audit log (Admin only)
# ---------------------------------------------------------------------------
def render_audit() -> None:
    st.caption("Who acted, in which role, when and why. Append-only trail.")
    c1, c2 = st.columns(2)
    action = c1.selectbox(
        "Action", ["All", "login", "failed_login", "logout", "anonymization",
                   "update", "view", "insert", "decrypt", "export", "consent",
                   "purge"], key="audit_action")
    role = c2.selectbox(
        "Role", ["All", "admin", "doctor", "receptionist", "unknown"],
        key="audit_role")
    try:
        logs = get_logs(limit=500, action=action, role=role)
        st.dataframe(logs, width="stretch", hide_index=True, height=420)
        st.download_button("Download audit log CSV",
                           logs.to_csv(index=False).encode("utf-8"),
                           "integrity_audit_log.csv", "text/csv", key="dl_logs")
        st.caption(f"{len(logs)} most recent event(s).")
    except Exception as exc:
        st.error(f"Could not load audit log: {exc}")


# ---------------------------------------------------------------------------
# Receptionist: manage + add (no sensitive values displayed)
# ---------------------------------------------------------------------------
def render_manage(user: dict) -> None:
    st.info("You can add/edit records but cannot view names, contacts or diagnoses.")
    try:
        df = read_df(
            "SELECT patient_id, date_added, consent, is_anonymized "
            "FROM patients ORDER BY patient_id")
        st.dataframe(df, hide_index=True, width="stretch")

        with st.expander("Edit a record"):
            pid = st.selectbox("Patient ID", df["patient_id"].tolist(), key="edit_pid")
            row = df[df["patient_id"] == pid].iloc[0]
            if int(row["is_anonymized"]) == 1:
                st.warning("This record is anonymised; editing is blocked.")
            else:
                with st.form("edit_form"):
                    contact = st.text_input("New contact", key="edit_contact")
                    diagnosis = st.text_input("New diagnosis", key="edit_diag")
                    consent_flag = st.checkbox(
                        "Patient consent obtained (GDPR Art. 6)",
                        value=bool(row["consent"]), key="edit_consent")
                    save = st.form_submit_button("Save")
                if save:
                    if not contact.strip() or not diagnosis.strip():
                        st.error("Contact and diagnosis cannot be empty.")
                    else:
                        ok = write(
                            "UPDATE patients SET contact=?, diagnosis=?, consent=? "
                            "WHERE patient_id=? AND is_anonymized=0",
                            (contact.strip(), diagnosis.strip(),
                             int(consent_flag), pid))
                        if ok:
                            log_action(user, "update",
                                       f"patient_id={pid} (not viewed)")
                            st.success("Record updated and logged.")
                            st.rerun()
    except Exception as exc:
        st.error(f"Could not manage records: {exc}")


def render_add(user: dict) -> None:
    with st.form("add_form"):
        name = st.text_input("Full name")
        contact = st.text_input("Contact number")
        diagnosis = st.text_input("Diagnosis")
        consent_flag = st.checkbox("Patient consent obtained (GDPR Art. 6)")
        submit = st.form_submit_button("Add patient", type="primary",
                                       width="stretch")
    if submit:
        digits = sum(ch.isdigit() for ch in contact)
        if not name.strip() or not diagnosis.strip() or digits < 10:
            st.error("Name and diagnosis required; contact needs 10+ digits.")
            log_action(user, "update", "rejected invalid new-patient form")
            return
        try:
            with get_connection() as conn:
                next_id = conn.execute(
                    "SELECT COALESCE(MAX(patient_id), 1020) + 1 FROM patients"
                ).fetchone()[0]
            ok = write(
                "INSERT INTO patients (patient_id, name, contact, diagnosis, "
                "consent, date_added, added_by) VALUES (?,?,?,?,?,?,?)",
                (next_id, name.strip(), contact.strip(), diagnosis.strip(),
                 int(consent_flag), datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                 user["user_id"]))
            if ok:
                log_action(user, "insert", f"patient_id={next_id} created")
                st.success(f"Patient {next_id} registered and logged.")
        except Exception as exc:
            st.error(f"Could not add patient: {exc}")


# ---------------------------------------------------------------------------
# Data tab: CSV backup (required) + retention timer (bonus)
# ---------------------------------------------------------------------------
def render_data(user: dict) -> None:
    tabs = st.tabs(["Backup / Export"] +
                   (["Retention timer"] if user["role"] == "admin" else []))
    with tabs[0]:
        st.caption("CSV export for recovery.")
        choice = st.selectbox(
            "Dataset", ["Anonymised patients"] +
            (["Raw patients", "Audit log"] if user["role"] == "admin" else []),
            key="export_choice")
        try:
            if choice == "Anonymised patients":
                df = read_df(
                    "SELECT patient_id, anonymized_name, anonymized_contact, "
                    "anonymized_diagnosis, is_anonymized, date_added FROM patients")
                name = "backup_anonymized.csv"
            elif choice == "Raw patients":
                df = read_df("SELECT * FROM patients")
                name = "backup_raw_admin.csv"
            else:
                df = get_logs(limit=10000)
                name = "backup_audit_log.csv"
            st.dataframe(df.head(20), hide_index=True, width="stretch")
            log_action(user, "export", f"csv export: {choice}")
            st.download_button("Download CSV",
                               df.to_csv(index=False).encode("utf-8"),
                               name, "text/csv", key="dl_backup")
        except Exception as exc:
            st.error(f"Export unavailable: {exc}")

    if user["role"] == "admin":
        with tabs[1]:
            st.caption("GDPR Art. 17 erasure after a configured window.")
            days = st.selectbox("Retention window (days)",
                                [30, 60, 90, 180, 365], index=2,
                                key="retention_days")
            try:
                rows = read_df("SELECT patient_id, date_added FROM patients")
                rows["date_added"] = pd.to_datetime(rows["date_added"])
                age = (datetime.now() - rows["date_added"]).dt.days
                oldest = int(age.max()) if len(age) else 0
                expired = rows[age > days]
                c1, c2 = st.columns(2)
                c1.metric("Oldest record (days)", oldest)
                c2.metric("Past retention", len(expired))
                st.progress(min(oldest / max(days, 1), 1.0))
                if st.button("Purge expired records", key="purge_btn") \
                        and not expired.empty:
                    ids = expired["patient_id"].tolist()
                    ok = write(
                        f"DELETE FROM patients WHERE patient_id IN "
                        f"({','.join('?' * len(ids))})",
                        tuple(int(i) for i in ids))
                    if ok:
                        log_action(user, "purge",
                                   f"deleted {len(ids)} record(s) older than {days} days")
                        st.success(f"{len(ids)} expired record(s) purged.")
                        st.rerun()
            except Exception as exc:
                st.error(f"Retention check failed: {exc}")


# ---------------------------------------------------------------------------
# Footer (availability signal)
# ---------------------------------------------------------------------------
def footer() -> None:
    uptime = int(time.time() - START_TIME)
    h, rem = divmod(uptime, 3600)
    m, s = divmod(rem, 60)
    st.divider()
    st.caption(f"Online · Uptime {h:02d}:{m:02d}:{s:02d} · "
               f"Last sync: {last_sync()} · SQLite: {os.path.basename(DB_PATH)}")


# ---------------------------------------------------------------------------
# Router
# ---------------------------------------------------------------------------
if "user" not in st.session_state:
    login_page()
    st.stop()

user = st.session_state.user
sidebar(user)
st.title("🏥 SecureCare")
st.caption("Privacy-centric hospital dashboard · GDPR aligned")

role = user["role"]
if role == "admin":
    tabs = st.tabs(["Overview", "Records", "Anonymize", "Audit Log", "Data"])
    views = [render_overview, lambda: render_records(user),
             lambda: render_anonymize(user), render_audit,
             lambda: render_data(user)]
elif role == "doctor":
    tabs = st.tabs(["Overview", "Records", "Data"])
    views = [render_overview, lambda: render_records(user),
             lambda: render_data(user)]
else:
    tabs = st.tabs(["Overview", "Records", "Add Patient"])
    views = [render_overview, lambda: render_records(user),
             lambda: render_add(user)]

for tab, view in zip(tabs, views):
    with tab:
        view()

footer()
