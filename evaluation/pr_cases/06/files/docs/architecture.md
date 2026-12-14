# Architecture

Three small modules sit on top of sqlite3: `users`, `orders` and `utils`. Configuration is read from the environment.

The database layer never builds SQL from user input.
