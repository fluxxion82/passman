package ai.passman.domain.base

// A data class prints every field, so a type carrying vault material writes its secret into
// anything that takes a toString: a log line, an exception message, a debugger view. Types holding
// one override toString and substitute this, keeping the fields that identify the object.
const val REDACTED = "<redacted>"
