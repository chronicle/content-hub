"""The address of a ``darkweb/forums`` post and the forum's host, as the event carries them.

The feed splits a post's address: ``domain`` is the base address the post was collected from, scheme included
(``https://forum.example/``, sometimes with a path), and ``url`` is the rest, relative to it
(``threads/5001``, ``index.php?topic=1``). Neither is an address or a host name by itself.
"""

from __future__ import annotations

import pytest

from group_ib_ti.core.case_feeds import forum_host, forum_post_url


@pytest.mark.parametrize(
    ("domain", "url", "expected"),
    [
        ("https://forum-a.example/", "threads/5001", "https://forum-a.example/threads/5001"),
        ("http://forum-a.example/", "index.php?topic=7", "http://forum-a.example/index.php?topic=7"),
        ("https://forum-a.example/", "showthread.php?t=1#post2", "https://forum-a.example/showthread.php?t=1#post2"),
        ("https://forum-a.example/", "?p=1", "https://forum-a.example/?p=1"),
        # no trailing slash on the base: one is put between the two
        ("https://forum-a.example", "threads/5001", "https://forum-a.example/threads/5001"),
        # a base with a path: the post is below it
        ("https://forum-a.example/vb5/", "node/12", "https://forum-a.example/vb5/node/12"),
        ("https://forum-a.example/index.php?", "topic=7", "https://forum-a.example/index.php?topic=7"),
        ("https://forum-a.example/index.php?/", "topic/7", "https://forum-a.example/index.php?/topic/7"),
        # the rest repeats the base's path: the post is read from the host, not from /forum/forum/
        ("https://forum-a.example/forum/", "forum/123-post1.html", "https://forum-a.example/forum/123-post1.html"),
        # ... also when the repeated part is a script and its query mark
        (
            "https://forum-a.example/index.php?/",
            "index.php?/topic/1-x/",
            "https://forum-a.example/index.php?/topic/1-x/",
        ),
        ("https://forum-a.example/index.php?", "index.php?a/9/", "https://forum-a.example/index.php?a/9/"),
        # a path that only starts alike is not a repeat
        ("https://forum-a.example/forum/", "forums/1", "https://forum-a.example/forum/forums/1"),
        # a login left in either part never reaches the address
        ("https://user:secret@forum-a.example/", "threads/1", "https://forum-a.example/threads/1"),
        (
            "https://mirror.example/",
            "https://user:secret@forum-a.example/threads/1",
            "https://forum-a.example/threads/1",
        ),
        ("http://user@forum-a.example:8080/f/", "t/1", "http://forum-a.example:8080/f/t/1"),
        # an address that is already whole is used as it is, whatever the base says
        ("https://mirror.example/", "https://forum-a.example/threads/1", "https://forum-a.example/threads/1"),
    ],
)
def test_the_post_address_is_the_base_and_the_rest(domain: str, url: str, expected: str) -> None:
    assert forum_post_url({"domain": domain, "url": url}) == expected


@pytest.mark.parametrize(
    ("domain", "url"),
    [
        ("https://forum-a.example/", ""),  # no post address was collected
        ("https://forum-a.example/", None),
        ("", "threads/5001"),  # nothing to complete the rest with
        (None, "threads/5001"),
        ("forum-a.example", "threads/5001"),  # no scheme: one is never guessed
        ("https://forum-a.example/", 'href="threads/1'),  # markup left in the value
        ("https://forum-a.example/", "threads/1 2"),
        ("https://forum-a.example/", "<a>threads/1"),
        ("https://forum a.example/", "threads/1"),
        ("https://[bad/", "threads/1"),
    ],
)
def test_without_a_whole_address_there_is_none(domain, url) -> None:
    assert forum_post_url({"domain": domain, "url": url}) == ""


def test_a_record_without_the_keys_has_no_address() -> None:
    assert forum_post_url({}) == "" and forum_host({}) == ""


@pytest.mark.parametrize(
    ("domain", "expected"),
    [
        ("https://forum-a.example/", "forum-a.example"),
        ("http://Forum-A.example/forum/", "forum-a.example"),
        ("https://forum-a.example", "forum-a.example"),
        ("http://forum-a.example:8080/", "forum-a.example"),
        ("forum-a.example", "forum-a.example"),  # a bare host is a host
        ("", ""),
        (None, ""),
        ("https:///threads", ""),
        ("not a host", ""),
        ("https://[bad/", ""),
    ],
)
def test_the_forum_host_is_the_host_of_the_base(domain, expected: str) -> None:
    assert forum_host({"domain": domain}) == expected
