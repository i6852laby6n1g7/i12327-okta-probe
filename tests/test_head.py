from src.textkit import head_token
from tests.context import collect


def test_head_token():
    assert head_token("alpha beta") == "alpha"
