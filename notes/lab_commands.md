# Lab Research & Commands

## 1. Extracting IP Addresses
We filter the log for failed passwords and use `awk` to grab the 4th-to-last field, which is always the IP.
```bash
grep "Failed password" dummy_auth.log | awk '{print $(NF-3)}'
```
## 2.Extracting Usernames (Logic Puzzle)
The username column shifts positions depending on whether the log says "invalid user" or not. I used an if/else statement to handle both cases dynamically
```bash
awk '{if ($4=="invalid"){print $6}else {print $4} }' dummy_auth.log
```
