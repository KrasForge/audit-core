"""Cairo / Starknet support (seamed pack).

Self-contained modules for auditing Starknet contracts written in Cairo. Cairo 1
runs over a STARK-provable VM where every value is a ``felt252`` field element,
so arithmetic and overflow semantics differ from EVM; Starknet also has native
account abstraction and L1<->L2 messaging. Kept separate from the EVM phases so
it can later move behind the domain-pack interface.
"""
