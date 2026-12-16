---
title: IAM AccessDenied Errors
access: public
---
An AccessDenied error means the IAM policy evaluation ended in an implicit or explicit deny.
Evaluation order: an explicit Deny always wins, then Allow statements, otherwise implicit deny.
Check the identity policy, permissions boundary, service control policies (SCPs) and session policies.
For cross-account access the resource policy and the IAM role trust policy must both allow the principal.
Use IAM Access Analyzer policy validation and the IAM policy simulator to find the blocking statement.
