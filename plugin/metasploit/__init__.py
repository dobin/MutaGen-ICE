"""Metasploit Framework integration plugin for MutaGen-ICE.

Contains the callback implementation (``callback.py`` + ``msgpack_codec.py``)
that polls the running Metasploit framework's ``msgrpc`` MessagePack RPC API
for active sessions, the candidate-source payload generator
(``agent_compile.py``) that runs the worktree's ``msfvenom``, an example config
(``config.json``), and setup/protocol notes.
"""
