"""Move (Aptos / Sui) support (seamed pack).

Self-contained modules for auditing Move packages. Aptos is the base (account /
global-storage model); Sui is a first-class sub-pack whose object-centric
ownership changes the bug surface materially. Kept separate from the EVM phases
so it can later move behind the domain-pack interface without touching existing
code. The package is named ``move_lang`` because ``move`` collides poorly as a
plain identifier; the pack and its CLI commands are still called "move".
"""
