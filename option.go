//go:build linux || darwin

package main

// option is a value that may be absent. Make one with some or none; the zero value is none.
type option[T any] struct {
	value T
	ok    bool
}

func some[T any](value T) option[T] { return option[T]{value: value, ok: true} }
func none[T any]() option[T]        { return option[T]{} }

// get returns the value and true, or the zero value and false if there is none.
func (o option[T]) get() (T, bool) { return o.value, o.ok }

// holds reports whether there is a value and it satisfies p.
func (o option[T]) holds(p func(T) bool) bool { return o.ok && p(o.value) }
