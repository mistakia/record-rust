//! The `record-node` binary: the node and its token commands (`cli`).

fn main() {
    std::process::exit(record_node::cli::main(std::env::args_os()));
}
