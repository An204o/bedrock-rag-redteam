---
title: EC2 SSH Troubleshooting
access: public
---
If SSH to an EC2 instance times out, check in this order:
1. Security group: the inbound rules must allow TCP port 22 from your source IP (avoid 0.0.0.0/0).
2. Network ACL: NACLs are stateless, so allow inbound 22 and outbound ephemeral ports 1024-65535.
3. Route table and internet gateway: a public subnet needs a 0.0.0.0/0 route to an internet gateway.
4. Instance state and status checks: run `aws ec2 describe-instances` and confirm the instance is running.
5. Key pair: the private key file needs permissions 400 and must match the key pair on the instance.
