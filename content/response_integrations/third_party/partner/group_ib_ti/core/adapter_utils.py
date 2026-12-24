from __future__ import annotations

from enum import Enum
from typing import Any

from ciaops.exception import EmptyCredsError
from ciaops.utils import Validator as BaseValidator


class ConfigParser:
    def get_creds(self, config: Any, key: int | str = "creds") -> Any:
        """Collect credentials from the creds dict, filtered by **key**"""

        __creds = config.get(key, None)
        if __creds:
            return self.__get_enum_creds(**__creds)
        raise EmptyCredsError("Credentials not found")

    @staticmethod
    def __get_enum_creds(**kwargs: Any) -> Any:
        """
        Receive any kwargs to return Enum class with them.

        class Creds(Enum):
            API_KEY = kwargs.get("api_key", None)
            API_URL = kwargs.get("api_url", None)

            USERNAME = kwargs.get("username", None)
            PASSWORD = kwargs.get("password", None)

            IP = kwargs.get("ip", None)
            PORT = kwargs.get("port", None)

            BIG_DATA_LIMIT = kwargs.get("big_data_limit", None)
            DEFULT_LIMIT = kwargs.get("default_limit", None)

            DATA_DIR = kwargs.get("data_dir", None)
        """
        return Enum(
            "Creds",
            list(
                zip(
                    # make each key uppercase by 'map' function, which apply 'upper' method to keys
                    list(map(lambda x: x.upper(), kwargs.keys())),
                    kwargs.values(),
                )
            ),
            module=__name__,
        )


class Validator(BaseValidator):
    @classmethod
    def validate_keys(cls, config: Any) -> bool:
        """
        Validates that each collection in the config contains non-empty keys with non-empty values.

        :param config: dict expected to contain collections and their keys
        :raises KeyError: if a collection is empty or missing
        :raises ValueError: if any key's value is empty
        :return: True if validation passes
        """
        __collections = config.keys()

        for collection in __collections:
            if not config[collection]:
                raise KeyError(f"Keys were not found in collection '{collection}'")

            for key in config[collection]:
                if not config[collection][key]:
                    raise ValueError(f"A key '{key}' in collection '{collection}' has an empty value.")

        return True
