use serde::Serialize;
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use zip::unstable::write::FileOptionsExt;

use crate::types::*;

const DATA_VERSION: u32 = 6;

pub struct OutputWriter {
    output_dir: PathBuf,
    no_zip: bool,
    zip_password: Option<String>,
    pretty_print: bool,
    #[allow(dead_code)]
    collector_version: String,
}

impl OutputWriter {
    pub fn new(output_dir: &str, no_zip: bool, zip_password: Option<String>, pretty_print: bool) -> Self {
        Self {
            output_dir: PathBuf::from(output_dir),
            no_zip,
            zip_password,
            pretty_print,
            collector_version: env!("CARGO_PKG_VERSION").to_string(),
        }
    }

    /// Write all collected data to JSON files and optionally ZIP
    pub fn write_all(&self, result: &crate::collectors::CollectionResult, methods: CollectionMethod) -> Result<Vec<PathBuf>, Box<dyn std::error::Error>> {
        fs::create_dir_all(&self.output_dir)?;
        let mut files = Vec::new();

        if !result.users.is_empty() {
            let path = self.write_json("users.json", &result.users, "users", methods.bits())?;
            files.push(path);
        }

        if !result.groups.is_empty() {
            let path = self.write_json("groups.json", &result.groups, "groups", methods.bits())?;
            files.push(path);
        }

        if !result.computers.is_empty() {
            let path = self.write_json("computers.json", &result.computers, "computers", methods.bits())?;
            files.push(path);
        }

        if !result.domains.is_empty() {
            let path = self.write_json("domains.json", &result.domains, "domains", methods.bits())?;
            files.push(path);
        }

        if !result.gpos.is_empty() {
            let path = self.write_json("gpos.json", &result.gpos, "gpos", methods.bits())?;
            files.push(path);
        }

        if !result.ous.is_empty() {
            let path = self.write_json("ous.json", &result.ous, "ous", methods.bits())?;
            files.push(path);
        }

        if !result.containers.is_empty() {
            let path = self.write_json("containers.json", &result.containers, "containers", methods.bits())?;
            files.push(path);
        }

        if !result.root_cas.is_empty() {
            let path = self.write_json("rootcas.json", &result.root_cas, "rootcas", methods.bits())?;
            files.push(path);
        }

        if !result.enterprise_cas.is_empty() {
            let path = self.write_json("enterprisecas.json", &result.enterprise_cas, "enterprisecas", methods.bits())?;
            files.push(path);
        }

        if !result.nt_auth_stores.is_empty() {
            let path = self.write_json("ntauthstores.json", &result.nt_auth_stores, "ntauthstores", methods.bits())?;
            files.push(path);
        }

        if !result.cert_templates.is_empty() {
            let path = self.write_json("certtemplates.json", &result.cert_templates, "certtemplates", methods.bits())?;
            files.push(path);
        }

        if !result.issuance_policies.is_empty() {
            let path = self.write_json("issuancepolicies.json", &result.issuance_policies, "issuancepolicies", methods.bits())?;
            files.push(path);
        }

        if !result.aiacas.is_empty() {
            let path = self.write_json("aiacas.json", &result.aiacas, "aiacas", methods.bits())?;
            files.push(path);
        }

        // ZIP if requested
        if !self.no_zip && !files.is_empty() {
            let zip_path = self.create_zip(&files)?;
            log::info!("Created ZIP archive: {:?}", zip_path);

            // Clean up individual JSON files
            for file in &files {
                let _ = fs::remove_file(file);
            }

            files.clear();
            files.push(zip_path);
        }

        Ok(files)
    }

    fn write_json<T: Serialize + Clone>(
        &self,
        filename: &str,
        data: &[T],
        data_type: &str,
        methods: u32,
    ) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let path = self.output_dir.join(filename);

        let output = BHOutput {
            meta: BHMeta {
                methods,
                data_type: data_type.to_string(),
                count: data.len(),
                version: DATA_VERSION,
            },
            data: data.to_vec(),
        };

        let mut file = fs::File::create(&path)?;
        let json = if self.pretty_print {
            serde_json::to_string_pretty(&output)?
        } else {
            serde_json::to_string(&output)?
        };
        file.write_all(json.as_bytes())?;

        log::info!("Wrote {} ({} objects) to {:?}", data_type, data.len(), path);
        Ok(path)
    }

    fn create_zip(&self, files: &[PathBuf]) -> Result<PathBuf, Box<dyn std::error::Error>> {
        let timestamp = chrono::Local::now().format("%Y%m%d%H%M%S");
        let zip_name = format!("BloodHound_{}.zip", timestamp);
        let zip_path = self.output_dir.join(&zip_name);

        let zip_file = fs::File::create(&zip_path)?;
        let mut zip = zip::ZipWriter::new(zip_file);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .compression_level(Some(9));

        // Add password if specified
        let options = if let Some(pwd) = &self.zip_password {
            options.with_deprecated_encryption(pwd.as_bytes())
        } else {
            options
        };

        for file_path in files {
            if let Some(name) = file_path.file_name().and_then(|n| n.to_str()) {
                let data = fs::read(file_path)?;
                zip.start_file(name, options)?;
                zip.write_all(&data)?;
            }
        }

        zip.finish()?;

        Ok(zip_path)
    }
}
