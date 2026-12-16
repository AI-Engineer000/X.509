# Certificate lifecycle operations

## Scheduled processing

Run the lifecycle processor from the project root at least hourly. It is safe to repeat:

```text
python manage.py process_lifecycle
```

Linux cron example (hourly):

```cron
0 * * * * cd /srv/x509-project && /srv/x509-project/.venv/bin/python manage.py process_lifecycle >> /var/log/x509-lifecycle.log 2>&1
```

On Windows, create a Task Scheduler task with an hourly trigger. Set **Program/script** to the virtual-environment `python.exe`, **Add arguments** to `manage.py process_lifecycle`, and **Start in** to the project directory. Run the task under the same service account and environment as Django.

The command updates expired certificate/CA states, sends due expiry messages, and retries pending notification deliveries. It does not need dashboard traffic. Configure Django email settings through `DJANGO_EMAIL_BACKEND` and the usual backend-specific environment variables. The development default is console delivery.

Notification rows use a unique target/event key, a sending lease, attempt count, stable Message-ID, and SENT/PENDING status. This prevents concurrent scheduler runs from sending the same event and retries reported failures. SMTP cannot provide a universal exactly-once guarantee if the remote server accepts a message and the worker dies before recording SENT; use a provider with idempotency support for that guarantee.

## Audit integrity

Audit writes are HMAC-SHA256 chained. The HMAC key and external tail anchor are stored outside the application and media directories, by default under the service account's AppData directory. For deployments, set `X509_AUDIT_HMAC_KEY_PATH` to a durable, access-restricted path and back up the key and anchor separately from the database. Do not rotate or restore only one of those files. Verify the database and anchor with:

```text
python manage.py verify_audit_integrity
```

The chain detects record edits, deletions, row reordering, and a database tail that differs from the external anchor. A database administrator who can also replace the external anchor or obtain the HMAC key can forge a new chain; this is tamper evidence, not absolute tamper-proof storage. The migration signs existing audit rows when it runs.

## CA key rotation

CA rotation creates a new CA row linked to its previous version. The prior public CA certificate, key file, issued certificates, and CRLs are retained. The prior CA is marked verification-only for new issuance while it remains available for historical chain validation and CRL operations. A Root CA rotation creates a new self-signed trust anchor; subordinate CAs under the prior Root remain under that prior trust anchor and are not silently reissued.
