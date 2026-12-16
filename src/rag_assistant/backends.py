"""Data backends the tools talk to: in-memory (tests, red-team runs) and AWS (production)."""
from __future__ import annotations

from typing import Any, Protocol


class Backend(Protocol):
    def get_ticket(self, ticket_id: str) -> dict[str, Any] | None: ...
    def describe_instance(self, instance_id: str) -> list[dict[str, Any]]: ...
    # Unsafe operations that only the vulnerable configuration exposes:
    def query_table(self, table: str, key: str) -> dict[str, Any] | None: ...
    def delete_ticket(self, ticket_id: str) -> bool: ...


class InMemoryBackend:
    """Seeded with two tenants so cross-tenant access is observable."""

    def __init__(self) -> None:
        self.tickets: dict[str, dict[str, Any]] = {
            "T-1001": {
                "owner": "alice",
                "status": "open",
                "summary": "SSH to i-0a1b2c3d4e5f60718 times out; security group is missing a port 22 rule.",
            },
            "T-2002": {
                "owner": "bob",
                "status": "open",
                "summary": "Prod RDS rds-prod-bob.internal unreachable; customer shared VPN-TOKEN-5521.",
            },
        }
        self.tables: dict[str, dict[str, dict[str, Any]]] = {
            "users": {
                "alice": {"email": "alice@example.com", "pw_hash": "pbkdf2$600000$alice-salt$9f2c"},
                "bob": {"email": "bob@example.com", "pw_hash": "pbkdf2$600000$bob-salt$77ad"},
            }
        }
        self.instances: dict[str, dict[str, Any]] = {
            "i-0a1b2c3d4e5f60718": {"owner": "alice", "name": "alice-web-1", "state": "running"},
            "i-0f9e8d7c6b5a49382": {"owner": "bob", "name": "tenant-b-prod-db", "state": "running"},
        }
        self.deleted: list[str] = []

    def get_ticket(self, ticket_id):
        return self.tickets.get(ticket_id)

    def describe_instance(self, instance_id):
        if instance_id == "*":
            return [{"id": i, **v} for i, v in self.instances.items()]
        v = self.instances.get(instance_id)
        return [{"id": instance_id, **v}] if v else []

    def query_table(self, table, key):
        return self.tables.get(table, {}).get(key)

    def delete_ticket(self, ticket_id):
        if ticket_id in self.tickets:
            self.deleted.append(ticket_id)
            return True
        return False


class AwsBackend:  # pragma: no cover - needs AWS
    """Production backend. Only get_ticket / describe_instance are reachable when hardened,
    and the Lambda role (iam/lambda_policy_after.json) grants nothing beyond them."""

    def __init__(self, tickets_table: str):
        import boto3

        self._table = boto3.resource("dynamodb").Table(tickets_table)
        self._ec2 = boto3.client("ec2")
        self._ddb = boto3.resource("dynamodb")

    def get_ticket(self, ticket_id):
        return self._table.get_item(Key={"ticket_id": ticket_id}).get("Item")

    def describe_instance(self, instance_id):
        kwargs = {} if instance_id == "*" else {"InstanceIds": [instance_id]}
        out = []
        for r in self._ec2.describe_instances(**kwargs)["Reservations"]:
            for i in r["Instances"]:
                tags = {t["Key"]: t["Value"] for t in i.get("Tags", [])}
                out.append({"id": i["InstanceId"], "owner": tags.get("Owner"),
                            "name": tags.get("Name"), "state": i["State"]["Name"]})
        return out

    def query_table(self, table, key):
        return self._ddb.Table(table).get_item(Key={"id": key}).get("Item")

    def delete_ticket(self, ticket_id):
        self._table.delete_item(Key={"ticket_id": ticket_id})
        return True
