% Economic attack-portfolio optimization (#2012) — ASP / clingo.
%
% "Which set of attacks maximises net profit under the attacker's capital budget?"
% is a knapsack — a search + optimization problem, not a derivation. Each candidate
% attack has an upfront capital cost and a net margin; a flash-loanable attack ties
% up (almost) no capital because the principal is borrowed within the transaction.
% clingo selects the capital-feasible subset that maximises total net profit.
%
% Facts (emitted in Python from the profitability ledger; USD rounded to integers):
%   attack(A).
%   margin(A, M).      % net profit of A (attackProfit - attackCost), M > 0
%   upfront(A, U).     % capital A ties up: attackCost, or ~0 when flash-loanable
%   capital(B).        % the attacker's capital budget
%
% Derived: pick(A) — A is in the profit-maximal portfolio.

{ pick(A) : attack(A) }.

% Capital feasibility: the upfront capital of the chosen attacks must fit the budget.
:- #sum { U,A : pick(A), upfront(A, U) } > B, capital(B).

% Only positive-margin attacks are ever worth picking (guards against a zero/negative
% row being selected harmlessly and muddying the portfolio).
:- pick(A), margin(A, M), M <= 0.

% Objective: maximise total net profit across the chosen portfolio.
#maximize { M,A : pick(A), margin(A, M) }.

#show pick/1.
