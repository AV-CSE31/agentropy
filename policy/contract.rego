package agentropy.contract

import rego.v1

results := [{"id": clause.id, "status": status(clause)} | some clause in input.clauses]

status(clause) := "SATISFIED" if satisfied(clause) == true
else := "VIOLATED" if satisfied(clause) == false
else := "UNRESOLVED"

satisfied(clause) := result if {
    clause.op == "equal"
    left := resolve(clause.left)
    right := resolve(clause.right)
    result := left == right
}

satisfied(clause) := result if {
    clause.op == "bounds"
    value := as_integer(resolve(clause.value))
    result := within_limits(clause, value)
}

satisfied(clause) := result if {
    clause.op == "conservation"
    left := sum(integers(flatten_amounts(resolve_terms(clause.inputs))))
    right := sum(integers(flatten_amounts(resolve_terms(clause.outputs))))
    result := left == right
}

satisfied(clause) := result if {
    clause.op == "aggregate"
    items := resolve(clause.values)
    is_array(items)
    path := object.get(clause, "item_path", [])
    value := aggregate(clause.function, project(items, path))
    result := within_limits(clause, value)
}

satisfied(clause) := result if {
    clause.op == "subset"
    left := resolve(clause.left)
    right := resolve(clause.right)
    is_array(left)
    is_array(right)
    result := contained(left, right)
}

contained(left, right) := true if {
    every element in left {
        element in right
    }
}
else := false

resolve(term) := term.literal if "literal" in object.keys(term)
else := at_path(input.sources, array.concat([term.source], term.path))

at_path(doc, path) := value if {
    value := object.get(doc, path, null)
    # Distinct defaults detect a missing path without reserving any JSON value.
    value == object.get(doc, path, false)
}

resolve_terms(terms) := values if {
    values := [value | some term in terms; value := resolve(term)]
    count(values) == count(terms)
}

flatten_amounts(terms) := [amount |
    some term in terms
    items := amount_group(term)
    some amount in items
]

amount_group(term) := term if is_array(term)
else := [term]

project(items, path) := values if {
    values := [value |
        some item in items
        value := at_path({"item": item}, array.concat(["item"], path))
    ]
    count(values) == count(items)
}

as_integer(value) := value if is_number(value)
else := to_number(value) if {
    is_string(value)
    regex.match("^(0|-?[1-9][0-9]{0,127})$", value)
}

integers(values) := numbers if {
    numbers := [number | some value in values; number := as_integer(value)]
    count(numbers) == count(values)
}

aggregate("count", values) := count(values)
aggregate("sum", values) := sum(integers(values))
aggregate("min", values) := min(integers(values))
aggregate("max", values) := max(integers(values))

limit(clause, field) := as_integer(resolve(clause[field])) if field in object.keys(clause)
else := null if not field in object.keys(clause)

within_limits(clause, value) := result if {
    lower := limit(clause, "minimum")
    upper := limit(clause, "maximum")
    result := inclusive(value, lower, upper)
}

inclusive(value, lower, upper) := true if {
    at_least(value, lower)
    at_most(value, upper)
}
else := false

at_least(_, null) if true
at_least(value, lower) if {
    lower != null
    value >= lower
}

at_most(_, null) if true
at_most(value, upper) if {
    upper != null
    value <= upper
}
