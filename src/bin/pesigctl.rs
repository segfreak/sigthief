use std::fs;
use std::io;
use std::path::PathBuf;
use std::process;

use clap::{Parser, Subcommand};
use env_logger;

use sigthief::{
  apply_signature, copy_signature, extract_signature, load_signature, remove_signature,
  save_signature,
};

#[derive(Parser)]
#[command(name = "pesigctl")]
#[command(about = "CLI driver for sigthief library", long_about = None)]
struct Cli {
  /// Be verbose (env_logger)
  #[arg(short, long, global = true)]
  verbose: bool,

  /// Don't modify files, just show what would be done
  #[arg(long, global = true)]
  dry_run: bool,

  #[command(subcommand)]
  command: Commands,
}

#[derive(Subcommand)]
enum Commands {
  /// Extract signature from a PE file to a .bin file
  Extract {
    /// Source PE file
    #[arg(short, long)]
    input: PathBuf,

    /// Output .bin file
    #[arg(short, long)]
    output: PathBuf,

    /// Overwrite output if exists
    #[arg(long)]
    overwrite: bool,
  },

  /// Apply signature from .bin file to a PE file
  Apply {
    /// Signature .bin file
    #[arg(short, long)]
    signature: PathBuf,

    /// Target PE file to modify
    #[arg(short, long)]
    target: PathBuf,

    /// Make a backup of target as <target>.bak before writing
    #[arg(long)]
    backup: bool,
  },

  /// Copy signature from one PE file to another
  Copy {
    /// Source PE file with signature
    #[arg(short, long)]
    source: PathBuf,

    /// Target PE file to apply signature to
    #[arg(short, long)]
    target: PathBuf,

    /// Make a backup of target as <target>.bak before writing
    #[arg(long)]
    backup: bool,
  },

  /// Remove signature from a PE file
  Remove {
    /// Target PE file to remove signature from
    #[arg(short, long)]
    input: PathBuf,

    /// Make a backup of target as <target>.bak before writing
    #[arg(long)]
    backup: bool,
  },
}

fn main() {
  let cli = Cli::parse();

  // init logging
  if cli.verbose {
    env_logger::Builder::from_default_env()
      .filter_level(log::LevelFilter::Debug)
      .init();
  } else {
    env_logger::init();
  }

  let res = match cli.command {
    Commands::Extract {
      input,
      output,
      overwrite,
    } => cmd_extract(input, output, overwrite, cli.dry_run),

    Commands::Apply {
      signature,
      target,
      backup,
    } => cmd_apply(signature, target, backup, cli.dry_run),

    Commands::Copy {
      source,
      target,
      backup,
    } => cmd_copy(source, target, backup, cli.dry_run),

    Commands::Remove { input, backup } => cmd_remove(input, backup, cli.dry_run),
  };

  if let Err(e) = res {
    log::error!("error: {}", e);
    process::exit(1);
  }
}

fn make_backup_if_requested(path: &PathBuf, dry_run: bool) -> io::Result<()> {
  let bak = path.with_extension(format!(
    "{}.bak",
    path.extension().and_then(|s| s.to_str()).unwrap_or("")
  ));
  // If extension empty, above will create ".bak" as extension; that's acceptable.
  if dry_run {
    log::info!(
      "DRY-RUN: would create backup: {} -> {}",
      path.display(),
      bak.display()
    );
    return Ok(());
  }
  log::info!("creating backup: {} -> {}", path.display(), bak.display());
  fs::copy(path, bak)?;
  Ok(())
}

fn cmd_extract(input: PathBuf, output: PathBuf, overwrite: bool, dry_run: bool) -> io::Result<()> {
  log::info!(
    "extract: from '{}' -> '{}'",
    input.display(),
    output.display()
  );
  let sig = extract_signature(&input)?;

  if output.exists() && !overwrite {
    return Err(io::Error::new(
      io::ErrorKind::AlreadyExists,
      format!(
        "output '{}' exists (use --overwrite to replace)",
        output.display()
      ),
    ));
  }

  if dry_run {
    log::info!(
      "DRY-RUN: would write {} bytes to '{}'",
      sig.len(),
      output.display()
    );
    return Ok(());
  }

  save_signature(&sig, &output)?;
  log::info!("saved {} bytes to '{}'", sig.len(), output.display());
  Ok(())
}

fn cmd_apply(signature: PathBuf, target: PathBuf, backup: bool, dry_run: bool) -> io::Result<()> {
  log::info!(
    "apply: signature '{}' -> target '{}'",
    signature.display(),
    target.display()
  );

  if backup {
    make_backup_if_requested(&target, dry_run)?;
  }

  let sig = load_signature(&signature)?;
  log::debug!("signature size: {}", sig.len());

  if dry_run {
    log::info!(
      "DRY-RUN: would append {} bytes to '{}' and update certificate table",
      sig.len(),
      target.display()
    );
    return Ok(());
  }

  apply_signature(&target, &sig)?;
  log::info!(
    "applied signature ({} bytes) to '{}'",
    sig.len(),
    target.display()
  );
  Ok(())
}

fn cmd_copy(source: PathBuf, target: PathBuf, backup: bool, dry_run: bool) -> io::Result<()> {
  log::info!(
    "copy: signature from '{}' -> target '{}'",
    source.display(),
    target.display()
  );

  if backup {
    make_backup_if_requested(&target, dry_run)?;
  }

  if dry_run {
    log::info!(
      "DRY-RUN: would copy signature from '{}' to '{}'",
      source.display(),
      target.display()
    );
    return Ok(());
  }

  copy_signature(&source, &target)?;
  log::info!(
    "copied signature from '{}' to '{}'",
    source.display(),
    target.display()
  );
  Ok(())
}

fn cmd_remove(input: PathBuf, backup: bool, dry_run: bool) -> io::Result<()> {
  log::info!("remove: from '{}'", input.display());

  if backup {
    make_backup_if_requested(&input, dry_run)?;
  }

  if dry_run {
    log::info!(
      "DRY-RUN: would zero certificate table entry and truncate file '{}'",
      input.display()
    );
    return Ok(());
  }

  remove_signature(&input)?;
  log::info!("signature removed from '{}'", input.display());
  Ok(())
}
