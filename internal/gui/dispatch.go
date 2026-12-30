package gui

import (
	"encoding/json"
	"fmt"
	"reflect"
	"slices"

	"wgsplit/internal/i18n"
)

// Методы, доступные окну через помощника.
var (
	ReadMethods = []string{"State", "Check", "ExitIPs", "Catalog", "Targets", "About"}
	AllMethods  = append([]string{"Start", "Stop", "Update", "Use", "ImportFiles", "DeleteProfile",
		"SetPreset", "SetRule", "AddDomain", "RemoveDomain", "SetAllTraffic", "SetMode", "AddService", "RemoveService", "Assign", "Unassign", "SetLanguage", "Logs"}, ReadMethods...)
)

// Dispatch вызывает метод App по имени с аргументами в виде JSON-массива.
func Dispatch(a *App, method, args string) (string, error) {
	if !slices.Contains(AllMethods, method) {
		return "", i18n.Errorf("неизвестный метод %q", method)
	}
	m := reflect.ValueOf(a).MethodByName(method)
	var raw []json.RawMessage
	if err := json.Unmarshal([]byte(args), &raw); err != nil {
		return "", err
	}
	if len(raw) != m.Type().NumIn() {
		return "", i18n.Errorf("%s: неверное число аргументов", method)
	}
	in := make([]reflect.Value, len(raw))
	for i, r := range raw {
		v := reflect.New(m.Type().In(i))
		if err := json.Unmarshal(r, v.Interface()); err != nil {
			return "", fmt.Errorf("%s: %w", method, err)
		}
		in[i] = v.Elem()
	}
	out := m.Call(in) // последний результат всегда error
	if err, _ := out[len(out)-1].Interface().(error); err != nil {
		return "", err
	}
	if len(out) == 1 {
		return "null", nil
	}
	b, err := json.Marshal(out[0].Interface())
	return string(b), err
}
