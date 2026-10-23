use burrow::{accounts, client, credentials, server};
use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "burrow", version, about = "Expose a local web server on a public HTTPS URL, like ngrok")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the relay on a public machine. It serves https://<name>.<domain> and accepts tunnels.
    Server(server::ServerArgs),
    /// Manage the accounts a server run with --users accepts.
    User(accounts::UserArgs),
    /// Expose a local HTTP server, e.g. `burrow http 3000`.
    Http(client::ClientArgs),
    /// Save your server, user and password (in the keychain) for `burrow http`.
    Login(credentials::LoginArgs),
    /// Forget the saved login.
    Logout,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Server(args) => server::run(args).await,
        Command::User(args) => accounts::run(args),
        Command::Http(args) => client::run(args).await,
        Command::Login(args) => credentials::login(args).await,
        Command::Logout => credentials::logout(),
    };
    if let Err(e) = result {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}
