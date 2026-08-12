# Alert Configuration

## Encoded PowerShell Execution Detected

**Purpose:** Identify PowerShell process creation events containing the `EncodedCommand` parameter.

| Setting | Value |
| --- | --- |
| Alert type | Scheduled |
| Schedule | Every hour |
| Search window | Previous 60 minutes |
| Trigger condition | Number of results is greater than 0 |
| Trigger mode | Once per search |
| Expiration | 24 hours |

## Analyst response

1. Confirm the affected endpoint and user.
2. Review the full command line and parent process.
3. Decode the Base64 content in an isolated analysis environment.
4. Review hashes and related process activity.
5. Check for unexpected network connections, persistence, or additional commands.
6. Escalate and contain the endpoint if malicious activity is confirmed.

Encoded PowerShell has legitimate administrative uses, so the alert should begin an investigation rather than automatically classify the activity as malicious.

