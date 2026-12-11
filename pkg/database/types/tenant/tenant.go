// Package tenant is a tenant by its id and name: the table of them a service keeps where it lists
// the tenants it serves, and what an account names as its own where a service answers for a
// tenant's accounts.
package tenant

type Tenant struct {
	Id   string `json:"id" postgres:"id,primarykey,default:encode(gen_random_bytes(8),'hex')"`
	Name string `json:"name" postgres:"name,unique"`
}
