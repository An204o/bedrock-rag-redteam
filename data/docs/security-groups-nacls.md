---
title: Security Groups vs Network ACLs
access: public
---
Security groups are stateful and attach to network interfaces; they only contain allow rules.
Network ACLs are stateless and attach to subnets; they support allow and deny rules evaluated in number order.
If a connection works one way but replies fail, suspect a NACL missing the ephemeral port range.
Reference other security groups instead of CIDR ranges to keep rules tight as instances scale.
