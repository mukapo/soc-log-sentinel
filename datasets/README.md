# Public Datasets for Evaluation

Raw downloaded log files live in `datasets/raw/` (git-ignored) so large external logs are not duplicated in Git history. Use `scripts/fetch_datasets.py` to pull any dataset locally in seconds using only the Python standard library.

## Available Sources

| Dataset Name | Source Repository | File | Licence | Description |
| :--- | :--- | :--- | :--- | :--- |
| `loghub-openssh` | [logpai/loghub](https://github.com/logpai/loghub/tree/master/OpenSSH) | `OpenSSH_2k.log` | MIT | 2,000 lines of real production OpenSSH server authentication logs (`LabSZ`). |
| `loghub-linux` | [logpai/loghub](https://github.com/logpai/loghub/tree/master/Linux) | `Linux_2k.log` | MIT | 2,000 lines of real Linux syslog/PAM (`sshd`, `ftpd`, `su`) authentication logs. |
| `loghub-windows` | [logpai/loghub](https://github.com/logpai/loghub/tree/master/Windows) | `Windows_2k.log` | MIT | 2,000 lines of real Windows Component-Based Servicing (CBS) logs. |
| `loghub-apache` | [logpai/loghub](https://github.com/logpai/loghub/tree/master/Apache) | `Apache_2k.log` | MIT | 2,000 lines of real Apache HTTP server error/status logs. |

## How to Fetch

```bash
# List available datasets
python3 scripts/fetch_datasets.py --list

# Download Loghub OpenSSH (primary evaluation dataset)
python3 scripts/fetch_datasets.py --dataset loghub-openssh

# Download Loghub Linux PAM logs
python3 scripts/fetch_datasets.py --dataset loghub-linux
```

## Ground-Truth Labels

Manual analyst review labels for alerts fired on public datasets are stored in `datasets/labels/` so `scripts/evaluate.py` can compute reproducible true-positive, false-positive, and precision counts without inventing numbers.
