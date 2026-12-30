use crate::config::{Configuration, MailSource};
use crate::hasher::create_hash;
use crate::mail::Mail;
use crate::state::FileType;
use anyhow::{Context, Result, ensure};
use flate2::read::GzDecoder;
use mailparse::{MailHeaderMap, ParsedMail};
use std::io::{Cursor, Read};
use tracing::{trace, warn};
use zip::ZipArchive;

/// Maximum size of all unpacked report files from a single mail in bytes.
/// Protects against small compressed files that expand to a huge amount of data.
const MAX_UNPACKED_SIZE: u64 = 64 * 1024 * 1024;

/// The contents of a file that can contain report data, along with its type
pub struct FileDataWithType {
    /// The type of the file
    pub file_type: FileType,
    /// The binary data of the file
    pub data: Vec<u8>,
}

/// In-memory representation of an unparsed report file with mail UID and hash
pub struct ReportFile {
    /// The type of the file
    pub file_type: FileType,
    /// ID of the mail that contained this report file
    pub mail_id: String,
    /// Binary data of the report file
    pub data: Vec<u8>,
    /// Hash of the report data AND mail ID.
    /// The mail ID needs to be included to avoid the same report file from multiple mails being treated as the same file!
    pub hash: String,
}

/// Read until the end, but fail when there are more bytes than the remaining budget
fn read_with_budget(reader: impl Read, budget: &mut u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    reader.take(*budget + 1).read_to_end(&mut data)?;
    let size = data.len() as u64;
    ensure!(size <= *budget, "Unpacked data is too big");
    *budget -= size;
    Ok(data)
}

/// Get zero or more report files from a ZIP archive
fn get_reports_from_zip(zip_bytes: &[u8], budget: &mut u64) -> Result<Vec<FileDataWithType>> {
    let cursor = Cursor::new(zip_bytes);
    let mut archive = ZipArchive::new(cursor).context("Failed to binary data as ZIP")?;

    let file_count = archive.len();
    if file_count == 0 {
        warn!("ZIP file is empty");
    }

    let mut files = Vec::new();
    for i in 0..file_count {
        let file = archive.by_index(i).context("Unable to get file from ZIP")?;
        let file_name = String::from_utf8_lossy(file.name_raw());
        let lower_file_name = file_name.to_lowercase();
        if lower_file_name.ends_with(".json") {
            let json_file =
                read_with_budget(file, budget).context("Failed to read JSON from ZIP")?;
            files.push(FileDataWithType {
                file_type: FileType::Json,
                data: json_file,
            });
        } else if lower_file_name.ends_with(".xml") {
            let xml_file = read_with_budget(file, budget).context("Failed to read XML from ZIP")?;
            files.push(FileDataWithType {
                file_type: FileType::Xml,
                data: xml_file,
            });
        } else {
            warn!("File {file_name} in ZIP is not a JSON or XML file, skipping...");
        }
    }

    Ok(files)
}

/// Merge name value of content type header in case its split like described
/// here: https://datatracker.ietf.org/doc/html/rfc2231#section-3
/// Please note that `mailparse` already removes the line breaks before this function is used!
fn merge_name_parts(value: &str) -> String {
    let mut out_buffer = String::new();
    let mut name_buffer = String::new();
    let mut next = 0;

    for segment in value.trim().split("; ") {
        let next_prefix = format!("name*{next}=");
        if let Some(mut candidate) = segment.trim().strip_prefix(&next_prefix).map(String::from) {
            next += 1;
            if candidate.ends_with(';') {
                candidate.pop();
            }
            if candidate.len() > 2 && candidate.starts_with('"') && candidate.ends_with('"') {
                candidate.remove(0);
                candidate.pop();
            }
            name_buffer += &candidate;
        } else if out_buffer.is_empty() {
            out_buffer += segment;
        } else {
            out_buffer += &format!("; {segment}");
        }
    }

    if !name_buffer.is_empty() {
        out_buffer += &format!("; name=\"{name_buffer}\"");
    }

    out_buffer
}

/// Get a single report file from a GZ archive
fn get_report_from_gz(gz_bytes: &[u8], budget: &mut u64) -> Result<Vec<u8>> {
    let gz = GzDecoder::new(gz_bytes);
    read_with_budget(gz, budget).context("Failed to read file from GZ archive")
}

pub fn extract_report_files(mail: &mut Mail, config: &Configuration) -> Result<Vec<ReportFile>> {
    // Consume mail body to avoid keeping the longer needed data in memory
    let body = mail.body.take().context("Missing mail body")?;

    let (dmarc_folder, tls_folder) = match config.mail_source {
        MailSource::Imap => (&config.imap_folder_dmarc, &config.imap_folder_tls),
        MailSource::Graph => (&config.graph_folder_dmarc, &config.graph_folder_tls),
    };
    let expect_all = dmarc_folder.is_none() && tls_folder.is_none();
    let expect_dmarc_report = expect_all || dmarc_folder.as_deref() == Some(&mail.folder);
    let expect_tls_report = expect_all || tls_folder.as_deref() == Some(&mail.folder);

    let mut budget = MAX_UNPACKED_SIZE;
    let mut report_files = Vec::new();
    let parsed = mailparse::parse_mail(&body).context("Failed to parse mail body")?;
    let parts: Vec<&ParsedMail> = parsed.parts().collect();
    let uid = mail.uid;

    trace!("Parsed mail with UID {uid} and found {} parts", parts.len());
    for (index, part) in parts.iter().enumerate() {
        let Some(content_type) = part.get_headers().get_first_value("Content-Type") else {
            trace!("Skipping part {index} of mail with UID {uid} because of missing content type",);
            continue;
        };
        trace!("Part {index} of mail with UID {uid} has content type '{content_type}'");

        // Some long names in content type headers names are split into multiple lines and parts:
        // application/octet-stream;
        //   name*0=amazonses.com!xxxxxxxxxxxxxxxxxxxxxx!1745884800!1745971200.xm;
        //   name*1=l.gz
        let content_type = merge_name_parts(&content_type);

        // Detect compression based on content type header.
        // In most cases is directly a ZIP or GZIP type, but in some cases its generic
        // and we need to check for a file name ending with a certain extension.
        // For example AWS uses such values:
        // Content-Type: application/octet-stream;name=amazonses.com!example.com!1722384000!1722470400.xml.gz
        if content_type.contains("application/zip")
            || content_type.contains("application/zip-compressed")
            || content_type.contains("application/x-zip-compressed")
            || content_type.contains("application/octet-stream") && content_type.contains(".zip")
        {
            trace!("Detected ZIP attachment for mail with UID {uid} in part {index}");
            let body = part
                .get_body_raw()
                .context("Failed to get raw body of attachment part")?;
            let report_files_zip = get_reports_from_zip(&body, &mut budget)
                .context("Failed to extract reports from ZIP attachment")?;
            trace!(
                "Extracted {} report files from ZIP in part {index} of mail with UID {uid}",
                report_files_zip.len()
            );
            for report in report_files_zip {
                let hash = create_hash(&[&report.data, mail.id.as_bytes()]);
                if (report.file_type == FileType::Xml && expect_dmarc_report)
                    || (report.file_type == FileType::Json && expect_tls_report)
                {
                    report_files.push(ReportFile {
                        file_type: report.file_type,
                        data: report.data,
                        mail_id: mail.id.clone(),
                        hash,
                    });
                }
            }
        } else if expect_dmarc_report
            && (content_type.contains("application/gzip")
                || content_type.contains("application/x-gzip")
                || (content_type.contains("application/octet-stream")
                    && content_type.contains(".xml.gz")))
        {
            trace!("Detected gzipped XML attachment for mail with UID {uid} in part {index}");
            let body = part
                .get_body_raw()
                .context("Failed to get raw body of attachment part")?;
            let xml = get_report_from_gz(&body, &mut budget)
                .context("Failed to extract XML from GZ attachment")?;
            let hash = create_hash(&[&xml, mail.id.as_bytes()]);
            report_files.push(ReportFile {
                file_type: FileType::Xml,
                data: xml,
                mail_id: mail.id.clone(),
                hash,
            });
        } else if expect_dmarc_report
            && (content_type.contains("text/xml")
                || (content_type.contains("application/octet-stream")
                    && content_type.contains(".xml")))
        {
            trace!("Detected uncompressed XML attachment for mail with UID {uid} in part {index}");
            let xml = part
                .get_body_raw()
                .context("Failed to get raw body of attachment part")?;
            let hash = create_hash(&[&xml, mail.id.as_bytes()]);
            report_files.push(ReportFile {
                file_type: FileType::Xml,
                data: xml,
                mail_id: mail.id.clone(),
                hash,
            });
        } else if expect_tls_report && content_type.contains("application/tlsrpt+gzip") {
            trace!("Detected gzipped JSON attachment for mail with UID {uid} in part {index}");
            let body = part
                .get_body_raw()
                .context("Failed to get raw body of attachment part")?;
            let json = get_report_from_gz(&body, &mut budget)
                .context("Failed to extract JSON from GZ attachment")?;
            let hash = create_hash(&[&json, mail.id.as_bytes()]);
            report_files.push(ReportFile {
                file_type: FileType::Json,
                data: json,
                mail_id: mail.id.clone(),
                hash,
            });
        } else if expect_tls_report
            && (content_type.contains("application/tlsrpt+json")
                || content_type.contains("application/json"))
        {
            trace!("Detected uncompressed JSON attachment for mail with UID {uid} in part {index}");
            let json = part
                .get_body_raw()
                .context("Failed to get raw body of attachment part")?;
            let hash = create_hash(&[&json, mail.id.as_bytes()]);
            report_files.push(ReportFile {
                file_type: FileType::Json,
                data: json,
                mail_id: mail.id.clone(),
                hash,
            });
        }
    }

    Ok(report_files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn budget() {
        let mut budget = 5;
        assert_eq!(
            read_with_budget([1, 2].as_slice(), &mut budget).unwrap(),
            [1, 2]
        );
        assert_eq!(budget, 3);
        assert!(read_with_budget([0; 4].as_slice(), &mut budget).is_err());
        assert_eq!(
            read_with_budget([0; 3].as_slice(), &mut budget).unwrap(),
            [0; 3]
        );
        assert_eq!(budget, 0);
        assert!(
            read_with_budget([].as_slice(), &mut budget)
                .unwrap()
                .is_empty()
        );
    }

    /// Returns the number of extracted DMARC and SMTP TLS files
    fn extract_from_folder(folder: &str, args: &[&str]) -> (usize, usize) {
        let body = "Content-Type: multipart/mixed; boundary=X\r\n\r\n\
            --X\r\nContent-Type: text/xml\r\n\r\n<a/>\r\n\
            --X\r\nContent-Type: application/json\r\n\r\n{}\r\n--X--\r\n";
        let mut mail = Mail {
            id: String::from("id"),
            account: String::new(),
            folder: folder.to_string(),
            uid: 1,
            size: body.len(),
            oversized: false,
            date: 0,
            subject: String::new(),
            sender: String::new(),
            to: String::new(),
            body: Some(body.as_bytes().to_vec()),
            xml_files: 0,
            json_files: 0,
            xml_parsing_errors: 0,
            json_parsing_errors: 0,
            dmarc_duplicates: Vec::new(),
            tls_duplicates: Vec::new(),
        };
        let args = std::iter::once(&"app").chain(args);
        let config = Configuration::try_parse_from(args).unwrap();
        let files = extract_report_files(&mut mail, &config).unwrap();
        let is_xml = |file: &&ReportFile| file.file_type == FileType::Xml;
        let xml = files.iter().filter(is_xml).count();
        (xml, files.len() - xml)
    }

    #[test]
    fn dedicated_folders() {
        assert_eq!(extract_from_folder("inbox", &[]), (1, 1));

        let imap = ["--imap-folder-dmarc=d", "--imap-folder-tls=t"];
        assert_eq!(extract_from_folder("d", &imap), (1, 0));
        assert_eq!(extract_from_folder("t", &imap), (0, 1));

        let graph = [
            "--mail-source=graph",
            "--graph-folder-dmarc=d",
            "--graph-folder-tls=t",
        ];
        assert_eq!(extract_from_folder("d", &graph), (1, 0));
        assert_eq!(extract_from_folder("t", &graph), (0, 1));
    }

    #[test]
    fn test_merge_name_parts() {
        let input = "application/octet-stream;  name*0=amazonses.com!xxxxxxxxxxxxxxxxxxxxxx!1745884800!1745971200.xm;  name*1=l.gz";
        let output = merge_name_parts(input);
        assert!(output.contains(
            "name=\"amazonses.com!xxxxxxxxxxxxxxxxxxxxxx!1745884800!1745971200.xml.gz\""
        ));

        let input = "application/octet-stream;  name*0=foo;  name*1=bar;  name*2=.jpeg";
        let output = merge_name_parts(input);
        assert!(output.contains("name=\"foobar.jpeg\""));

        let input = "application/octet-stream; name*0=\"foo\"; name*1=\"bar\"; name*2=\".jpeg\"";
        let output = merge_name_parts(input);
        assert!(output.contains("name=\"foobar.jpeg\""));
    }
}
