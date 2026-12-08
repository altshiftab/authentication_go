// Package tenant is the table of the tenants a login serving every tenant signs accounts in for,
// which an account belongs to by naming one.
package tenant

type Tenant struct {
	Id   string `json:"id" postgres:"id,primarykey,default:encode(gen_random_bytes(8),'hex')"`
	Name string `json:"name" postgres:"name,unique"`
}
