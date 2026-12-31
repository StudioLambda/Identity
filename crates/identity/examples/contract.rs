//! Prints the contract of the management API, for the tools that check it and make the types
//! of the console from it.

use identity::api::contract;

fn main() {
    println!("{}", contract::json());
}
