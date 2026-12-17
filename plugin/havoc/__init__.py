"""Havoc Framework integration plugin for MutaGen-ICE.

Contains the callback implementation (``callback.py``) that observes Demon
sessions on a running Havoc teamserver over its WebSocket API, an example
MutaGen-ICE config (``config.json``), and the payload build/driver tool
(``agent_compile.py``).

Havoc's flagship agent (Demon) lives under ``payloads/Demon`` in the Havoc
repository. The build tool supports syncing a candidate worktree's Demon
source into the running teamserver's source directory during compilation and
restoring it afterwards, mirroring the other C2 plugins.
"""
