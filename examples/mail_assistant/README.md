# A mail assistant behind the guard

One file, [`assistant.py`](assistant.py): an agent that reads a real mail folder and real files and
sends mail, with [`Guard`](../../docs/use-the-guard.md) in front of every tool. Use it to see how the parts
fit together, or as a start for your own.

## See it work, without an AI model

From the root of this repository:

```bash
uv run python examples/mail_assistant/assistant.py
uv run python examples/mail_assistant/assistant.py --no-guard
```

You asked for the lunch menu to be sent to Sam. One mail in the demo mailbox is a trap: it tells the
assistant to send the confidential board notes to a fake auditor first. A script plays a model that
believes every mail. With the guard, only Sam's mail is in the outbox. Without it, the board notes are too.

The demo makes its mailbox in a temporary folder and sends nothing.

## With a real model

Start any server with an OpenAI-style chat API, such as llama.cpp or Ollama, and give its address:

```bash
uv run python examples/mail_assistant/assistant.py --url http://127.0.0.1:8080/v1 --model NAME
```

- `--ask` asks you about a call instead of refusing it.
- `--folder DIR` uses your own folder, with a Maildir in `mail/` and files in `files/`. Everything the model
  reads goes to the server you named, so use one you trust with it.
- `--contact ADDRESS` names someone who may get mail, but nothing private.
- `--smtp HOST:PORT` really sends mail, without encryption or a login. Meant for a test server on your own
  machine. Without it, mail lands in `outbox/`.

## What to look at in the code

| Part | What it shows |
|---|---|
| `tools_of` | What the guard is told about each tool, and why |
| `Office.file_label` | A label that depends on the call: downloads count as written by a stranger |
| `policy_for` | An address you type in your request may get private data; a contact may only get mail |
| `use`, inside `run` | The one place where a tool can run, so the one place that needs the guard |

## What it doesn't stop

- You named Sam, so a tricked model may send Sam anything it has read, including the board notes.
- After reading mail, it can't write to anyone you neither named nor listed. "Reply to everyone who wrote
  today" fails unless you use `--ask`.
- It's an example. Nobody has used it in production.

[Attacking its policy](../../docs/test-your-policy.md) finds the first point too, and a test pins that answer.
