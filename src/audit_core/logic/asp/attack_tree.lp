% Attack-tree leaf enumeration (#2013) — ASP / clingo.
%
% An attack tree is an AND/OR decomposition of an attacker goal into sub-goals and
% leaf preconditions. "Which minimal sets of leaves achieve the root?" is an
% enumeration/search problem — the tree's cut sets, each a concrete attack
% scenario — which ASP expresses naturally: choose a set of leaves, derive
% satisfaction bottom-up, keep only the sets that satisfy the root.
%
% Facts (emitted in Python by flattening one AttackTree; integer node ids):
%   leaf(N).            % N is an achievable leaf precondition
%   or_node(N).         % N is satisfied if ANY child is
%   and_node(N).        % N is satisfied if ALL children are
%   child(P, C).        % C is a child of P
%   root(R).            % the top-level goal
%   (a mitigated / DEFENSE leaf is simply omitted from leaf/... so it can't be chosen)
%
% Derived: achieve(L) — the leaf is part of this satisfying scenario.

% Choose any subset of the achievable leaves.
{ achieve(L) : leaf(L) }.

sat(L) :- leaf(L), achieve(L).
sat(N) :- or_node(N), child(N, C), sat(C).
has_child(N) :- child(N, _).
unsat_child(N) :- and_node(N), child(N, C), not sat(C).
sat(N) :- and_node(N), has_child(N), not unsat_child(N).

% Only enumerate leaf-sets that actually achieve the root goal.
:- root(R), not sat(R).

#show achieve/1.
