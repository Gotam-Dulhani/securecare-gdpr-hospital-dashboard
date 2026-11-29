# securecare-gdpr-hospital-dashboard

SecureCare is a GDPR-aligned hospital management dashboard built with Python, Streamlit, and SQLite. It demonstrates the CIA triad with PBKDF2 authentication, role-based access, Fernet encryption, patient data anonymization, audit logging, CSV backup/export, uptime tracking, consent management, and data retention controls for secure healthcare records.

## Run
```bash
pip install streamlit pandas cryptography
streamlit run app.py
```

## Demo Credentials
- Admin: `admin / admin123`
- Doctor: `Dr. Bob / doc123`
- Receptionist: `Alice_recep / rec123`
