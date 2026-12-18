"""Authorization state model. No session import, storage or Telegram client."""

from dataclasses import dataclass
from uuid import uuid4


@dataclass
class Installation:
    installation: str
    authorization: str | None = None

    @classmethod
    def fresh(cls):
        return cls(uuid4().hex)

    def confirm(self, installation: str):
        if installation != self.installation:
            raise ValueError("Fresh authorization required")
        self.authorization = installation

    def revoke(self):
        self.authorization = None
        self.installation = uuid4().hex
