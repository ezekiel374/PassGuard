
"""
PassGuard Week 4 Secure Passphrase Generator
"""

import secrets


# Available words for my  passphrase generation.

WORDS = [
    "kunle",
    "skillme",
    "code",
    "action",
    "ignore",
    "amber",
    "anchor",
    "autumn",
    "bamboo",
    "beacon",
    "breeze",
    "candle",
    "castle",
    "cedar",
    "cloud",
    "comet",
    "coral",
    "crystal",
    "dawn",
    "desert",
    "diamond",
    "eagle",
    "earth",
    "ember",
    "falcon",
    "feather",
    "forest",
    "galaxy",
    "garden",
    "glacier",
    "harbor",
    "horizon",
    "island",
    "jasmine",
    "journey",
    "lantern",
    "lemon",
    "lotus",
    "meadow",
    "meteor",
    "midnight",
    "mountain",
    "ocean",
    "olive",
    "orchid",
    "pebble",
    "planet",
    "rainbow",
    "river",
    "saffron",
    "shadow",
    "silver",
    "sunrise",
    "thunder",
    "velvet",
    "willow",
    "winter",
    "zephyr"
]


def generate_passphrase(word_count=4, separator="-"):
    """
    Generating a secure passphrase.

    word_count: Integer specifying how many words to select.
    separator: String placed between the selected words.
    """

    if (
        not isinstance(word_count, int)
        or isinstance(word_count, bool)
        or word_count < 3
        or word_count > 12
    ):
        raise ValueError(
            "Word count must be an integer between 3 and 12."
        )

    if not isinstance(separator, str):
        raise ValueError(
            "Separator must be a string."
        )

    if not separator:
        raise ValueError(
            "Separator cannot be empty."
        )

    selected_words = [
        secrets.choice(WORDS)
        for _ in range(word_count)
    ]

    return separator.join(selected_words)
