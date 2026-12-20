"""Merlin C2 integration plugin for MutaGen-ICE.

Contains the callback implementation (``callback.py``) that talks to the
Merlin server's authenticated gRPC API, the candidate-source agent compiler
(``agent_compile.py``) that builds the Windows agent from a worktree using the
repo's Makefile, an example config (``config.json``), and setup/protocol notes.
"""
