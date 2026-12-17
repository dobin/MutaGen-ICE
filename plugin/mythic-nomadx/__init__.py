"""Mythic NomadX (http profile) integration plugin.

Contains the callback implementation (``callback.py``) that observes Mythic
callbacks through its Hasura GraphQL API, an example Mutagen-ICE config
(``config.json``), and the payload build/driver tool
(``build_mythic_payload.py`` / ``agent_compile.py``).

Unlike the Xenon plugin, NomadX uses Mythic's built-in ``http`` C2 profile
(no uploaded ``raw_c2_config`` variation) and has a Zig source tree with
``nomadx`` build parameters.
"""
