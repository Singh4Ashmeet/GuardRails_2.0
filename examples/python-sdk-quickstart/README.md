# GuardAxis Python SDK quickstart

This example uses the remote GuardAxis platform client. It requires an
application credential created in the authenticated Developer workspace.

## Install

Build the local wheel from the repository, then install it into a clean
environment:

```bash
python -m pip install dist/guardaxis-0.5.0-py3-none-any.whl
```

The remote client supports Python 3.11–3.13 and uses `httpx`. The embedded
local middleware is optional and is installed with the `embedded` extra.

## Run

```bash
copy .env.example .env  # Windows
python app.py
```

The example makes a real authenticated inspection request and prints the
decision and durable audit ID. It does not retry inspection POSTs: a timeout
must stop the protected model/tool path and be handled by the host application.

Never commit the `.env` file or an application credential.
