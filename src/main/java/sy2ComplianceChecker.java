import java.io.BufferedWriter;
import java.io.ByteArrayOutputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.Writer;
import java.sql.*;
import java.text.SimpleDateFormat;
import java.util.*;
import java.util.regex.*;
import javax.mail.BodyPart;
import javax.mail.Message;
import javax.mail.Multipart;
import javax.mail.Session;
import javax.mail.Transport;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeBodyPart;
import javax.mail.internet.MimeMessage;
import javax.mail.internet.MimeMultipart;
import javax.mail.util.ByteArrayDataSource;
import javax.naming.NamingException;
import org.apache.poi.ss.usermodel.*;
import org.apache.poi.xssf.usermodel.XSSFWorkbook;
import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

public class sy2ComplianceChecker {

    private static final String SMTP_HOST = "xx.xx.xx.xx";
    private static final String SMTP_PORT = "25";
    private static final String MAIL_FROM = "xxx@xxx.com";
    private static final String MAIL_TO = "xxx@xxx.com";
    private static final SimpleDateFormat sdf = new SimpleDateFormat();
    private static final Calendar cal = Calendar.getInstance();
    private static Writer fw = null;
    private static String fileLog = "";

    public static void main(String[] args) throws NamingException, IOException, InterruptedException {
        sy2ComplianceChecker auditApp = new sy2ComplianceChecker();
        if (args.length == 0 || args.length < 2) {
            System.out.println("Illegal Parameter");
            return;
        } else {
            auditApp.executeAuditProcess(args);
        }
    }

    public void executeAuditProcess(String[] args) throws NamingException, IOException, InterruptedException {
        String serverName = "xx.xx.xx.xx";
        String portNumber = "1433";
        String databaseName = "xxx";
        String connUrl = "jdbc:sqlserver://" + serverName + ":" + portNumber + ";databaseName=" + databaseName + ";encrypt=true;trustServerCertificate=true;";

        String dbUsername = null;
        String dbPassword = null;
        dbUsername = "123";
        dbPassword = "456";

        sdf.applyPattern("yyyyMMdd_HHmmss");  //套用新格式
        String[] arrStr = sdf.format(cal.getTime()).split(" ");
        //fileLog = "C:\\Script_File\\LOG\\sy2ComplianceChecker_"+arrStr[0]+".log";
        fileLog = "H:\\sy2ComplianceChecker_" + arrStr[0] + ".log";
        fw = new BufferedWriter(new OutputStreamWriter(new FileOutputStream(fileLog, true), "UTF-8"));

        sdf.applyPattern("yyyyMMdd HHmmss");  //套用新格式

        if (fw != null) {
            fw.write("[START] Date:" + sdf.format(cal.getTime()) + "\r\n");
            fw.flush();
            System.out.println(sdf.format(cal.getTime()) + " Database connecting....");

            try (Connection conn = DriverManager.getConnection(connUrl, dbUsername, dbPassword)) {
                conn.setAutoCommit(false); // 事務控制
                // 1. 撈取啟用的規則
                List<Map<String, String>> rules = fetchActiveRules(conn);
                //System.out.println(rules.toString());
                // 2. 撈最新一筆 RawLog
                String sqlLog =
                        "WITH rowData AS ( " +
                        "     SELECT " +
                        "        r.logdate max_logDate, " +
                        "        r.rawjson rawJson, " +
                        //        -- 自動從 RawJson 抽取 HostName (假設 JSON 頂層 key 為 HostName)
                        "        JSON_VALUE(r.rawjson, '$.HostName') AS HostName, " +
                        "        ROW_NUMBER() OVER ( " +
                        "            PARTITION BY JSON_VALUE(r.rawjson, '$.HostName') " +
                        "            ORDER BY r.logdate DESC " +
                        "        ) AS RowNum " +
                        "    FROM dbo.RawLogLanding r " +
                        " ) " +
                        "    SELECT max_logDate, HostName, rawJson " +
                        " FROM rowData " +
                        " WHERE rownum = 1; ";

                // 彙整所有主機的稽核結果，稍後合併成單一封郵件、每台主機一個工作表
                Map<String, List<AuditResultItem>> hostResultsMap = new LinkedHashMap<>();
                Map<String, String> hostLogDateMap = new LinkedHashMap<>();

                try (PreparedStatement pstmt = conn.prepareStatement(sqlLog);
                     ResultSet rs = pstmt.executeQuery()) {
                    while (rs.next()) {
                        String max_logDate = rs.getString("max_logDate");
                        String hostName = rs.getString("HostName");
                        String rawJson = rs.getString("rawJson");

                        // 3. 逐項進行稽核比對
                        List<AuditResultItem> auditResults = new ArrayList<>();
                        for (Map<String, String> rule : rules) {
                            String targetHosts = rule.get("TargetHosts");

                            // 檢查主機適用範圍
                            if (!"*".equals(targetHosts) && !Arrays.asList(targetHosts.split(",")).contains(hostName)) {
                                continue;
                            }
                            // 提取 JSON 當下的實際值
                            String actualValue = extractJsonValue(rawJson, rule.get("JsonPath"));

                            // 執行邏輯比對
                            boolean isPass = evaluateOperator(actualValue, rule.get("Operator"), rule.get("ExpectedValue1"), rule.get("ExpectedValue2"));

                            // 格式化期望值顯示
                            String expectedDisplay = formatExpectedValue(rule.get("Operator"), rule.get("ExpectedValue1"), rule.get("ExpectedValue2"));
                            // 記錄結果 (不論合規與否皆記錄當前值)
                            auditResults.add(new AuditResultItem(
                                    rule.get("Category"),
                                    rule.get("RuleName"),
                                    actualValue,        // 採集到的當前值
                                    expectedDisplay,    // 標準期望值
                                    isPass,             // 合規與否
                                    isPass ? "符合標準" : rule.get("ErrorMessage")
                            ));
                        }
                        // 4. 彙整該主機的稽核結果，待所有主機處理完畢後統一寄送
                        hostResultsMap.put(hostName, auditResults);
                        hostLogDateMap.put(hostName, max_logDate);
                        // 5. 標記 RawLogLanding 為已處理 (isprocessed = 1)
                        //updateLogStatus(conn, logId, 1, null);
                    }
                }

                // 6. 所有主機都掃描完畢後，合併成單一封郵件（xlsx 附件，每台主機各一個 sheet）寄出
                if (!hostResultsMap.isEmpty()) {
                    sendNotification2(hostResultsMap, hostLogDateMap, "[資安稽核通知] 主機組態彙整報告");
                }

                conn.commit();
            } catch (Exception e) {
                e.printStackTrace();
            }
        }
    }

    private String extractJsonValue(String jsonStr, String jsonPath) {
        if (jsonStr == null || jsonPath == null || jsonStr.trim().isEmpty()) {
            return "N/A";
        }
        try {
            JSONObject root = new JSONObject(jsonStr);
            String path = jsonPath.trim().replace("$.", "");
            // =========================================================
            // 情境 A：陣列條件篩選，例如 M5_importantSVC[?(@.Name == "nxlog")].Status
            // =========================================================
            if (path.contains("[?")) {
                Pattern pattern = Pattern.compile("^(.+?)\\[\\?\\s*\\(@\\.(.+?)\\s*==\\s*['\"]?(.*?)['\"]?\\)\\s*\\]\\.(.+)$");
                Matcher matcher = pattern.matcher(path);
                if (matcher.find()) {
                    String arrayKey = matcher.group(1).trim();   // M5_importantSVC
                    String filterKey = matcher.group(2).trim();  // Name
                    String filterVal = matcher.group(3).trim();  // nxlog
                    String targetKey = matcher.group(4).trim();  // Status
                    JSONArray array = root.optJSONArray(arrayKey);
                    if (array != null) {
                        for (int i = 0; i < array.length(); i++) {
                            JSONObject item = array.optJSONObject(i);
                            if (item != null && item.has(filterKey) && filterVal.equals(String.valueOf(item.get(filterKey)))) {
                                return item.has(targetKey) ? String.valueOf(item.get(targetKey)) : "無此數據";
                            }
                        }
                    }
                }
                return "無此數據";
            }
            // =========================================================
            // 情境 B：陣列通配符撈取，例如 M12_IISInfo[*].X-FEServer
            // =========================================================
            if (path.contains("[*]")) {
                Pattern pattern = Pattern.compile("^(.+?)\\[\\*\\]\\.(.+)$");
                Matcher matcher = pattern.matcher(path);
                if (matcher.find()) {
                    String arrayKey = matcher.group(1).trim();  // M12_IISInfo
                    String targetKey = matcher.group(2).trim(); // X-FEServer
                    JSONArray array = root.optJSONArray(arrayKey);
                    if (array != null && array.length() > 0) {
                        List<String> values = new ArrayList<>();
                        for (int i = 0; i < array.length(); i++) {
                            JSONObject item = array.optJSONObject(i);
                            if (item != null && item.has(targetKey)) {
                                Object val = item.get(targetKey);
                                values.add(val == JSONObject.NULL ? "null" : String.valueOf(val));
                            }
                        }
                        if (!values.isEmpty()) {
                            // 將陣列中所有抓到的值用逗號串接起來
                            return String.join(", ", values);
                        }
                    }
                }
                return "無此數據";
            }
            // =========================================================
            // 情境 C：一般單層 / 階層 Key，例如 HostName 或 Disks.Drive
            // =========================================================
            String[] keys = path.split("\\.");
            Object current = root;
            for (int i = 0; i < keys.length; i++) {
                String key = keys[i].trim();
                if (current instanceof JSONObject) {
                    JSONObject obj = (JSONObject) current;
                    if (!obj.has(key)) return "無此數據";
                    if (i == keys.length - 1) {
                        Object result = obj.get(key);
                        return result == JSONObject.NULL ? "null" : String.valueOf(result);
                    } else {
                        current = obj.get(key);
                    }
                } else {
                    return "無此數據";
                }
            }
        } catch (JSONException e) {
            return "N/A";
        }
        return "無此數據";
    }

    private String extractJsonValue2(String jsonStr, String jsonPath) {
        if (jsonStr == null || jsonPath == null || jsonStr.trim().isEmpty()) {
            return "N/A";
        }
        try {
            // 1. 將字串解析為完整的 JSON 物件
            JSONObject root = new JSONObject(jsonStr);
            String path = jsonPath.trim().replace("$.", "");
            // =========================================================
            // 情境 A：陣列條件篩選
            // 例如：M5_importantSVC[?(@.Name == "nxlog")].Status
            // =========================================================
            if (path.contains("[?")) {
                // 用簡單正則解析出：[1]陣列名 [2]篩選鍵 [3]篩選值 [4]目標鍵
                Pattern pattern = Pattern.compile("^(.+?)\\[\\?\\s*\\(@\\.(.+?)\\s*==\\s*['\"]?(.*?)['\"]?\\)\\s*\\]\\.(.+)$");
                Matcher matcher = pattern.matcher(path);
                if (matcher.find()) {
                    String arrayKey = matcher.group(1).trim();   // M5_importantSVC
                    String filterKey = matcher.group(2).trim();  // Name
                    String filterVal = matcher.group(3).trim();  // nxlog
                    String targetKey = matcher.group(4).trim();  // Status
                    JSONArray array = root.optJSONArray(arrayKey);
                    if (array != null) {
                        for (int i = 0; i < array.length(); i++) {
                            JSONObject item = array.optJSONObject(i);
                            // 比對 FilterKey 的值是否符合 FilterVal
                            if (item != null && item.has(filterKey) && filterVal.equals(String.valueOf(item.get(filterKey)))) {
                                return item.has(targetKey) ? String.valueOf(item.get(targetKey)) : "無此數據";
                            }
                        }
                    }
                }
                return "無此數據";
            }
            // =========================================================
            // 情境 B：一般單層 / 階層 Key
            // 例如：HostName 或 Disks.Drive 或 M1_pwPolicy.HistorySize
            // =========================================================
            String[] keys = path.split("\\.");
            Object current = root;
            for (int i = 0; i < keys.length; i++) {
                String key = keys[i].trim();
                if (current instanceof JSONObject) {
                    JSONObject obj = (JSONObject) current;
                    if (!obj.has(key)) return "無此數據";
                    // 最後一層直接取出數值，否則繼續往下走
                    if (i == keys.length - 1) {
                        Object result = obj.get(key);
                        return result == JSONObject.NULL ? "null" : String.valueOf(result);
                    } else {
                        current = obj.get(key);
                    }
                } else {
                    return "無此數據";
                }
            }
        } catch (JSONException e) {
            // JSON 格式錯誤
            return "N/A";
        }
        return "無此數據";
    }

    // 運算子判斷邏輯
    private boolean evaluateOperator(String actual, String op, String val1, String val2) {
        if ("無此數據".equals(actual) || "N/A".equals(actual)) return false;
        try {
            switch (op.trim().toUpperCase()) {
                case "=": return actual.equalsIgnoreCase(val1.trim());
                case "!=": return !actual.equalsIgnoreCase(val1.trim());
                case ">": return Double.parseDouble(actual) > Double.parseDouble(val1.trim());
                case ">=": return Double.parseDouble(actual) >= Double.parseDouble(val1.trim());
                case "<": return Double.parseDouble(actual) < Double.parseDouble(val1.trim());
                case "<=": return Double.parseDouble(actual) <= Double.parseDouble(val1.trim());
                case "BETWEEN":
                    double v = Double.parseDouble(actual);
                    return v >= Double.parseDouble(val1.trim()) && v <= Double.parseDouble(val2.trim());
                case "IN":
                    return Arrays.stream(val1.split(",")).map(String::trim).anyMatch(actual::equalsIgnoreCase);
                case "NOT IN":
                    return Arrays.stream(val1.split(",")).map(String::trim).noneMatch(actual::equalsIgnoreCase);
                default: return false;
            }
        } catch (Exception e) {
            return false;
        }
    }

    private String formatExpectedValue(String op, String val1, String val2) {
        if ("BETWEEN".equalsIgnoreCase(op)) {
            return val1 + " ~ " + val2;
        }
        return op + " " + val1;
    }

    /**
     * 將所有主機的稽核結果整合成單一封郵件寄出：內文為總覽摘要，
     * 詳細稽核結果以 xlsx 附件呈現，每台主機各自一個工作表。
     */
    private static void sendNotification2(Map<String, List<AuditResultItem>> hostResultsMap, Map<String, String> hostLogDateMap, String emailSubject) {
        Properties props = new Properties();
        props.put("mail.smtp.host", SMTP_HOST);
        props.put("mail.smtp.port", SMTP_PORT);

        Session session = Session.getInstance(props, null);

        try {
            byte[] xlsxBytes = buildReportWorkbook(hostResultsMap, hostLogDateMap);

            MimeMessage msg = new MimeMessage(session);
            msg.setFrom(new InternetAddress(MAIL_FROM));
            msg.setRecipients(Message.RecipientType.TO, InternetAddress.parse(MAIL_TO));
            msg.setSubject(emailSubject); // 帶入動態主旨

            StringBuilder html = new StringBuilder();
            html.append("<h2>主機組態報告</h2>");
            html.append("<p>系統已完成下列 ").append(hostResultsMap.size()).append(" 台主機的組態掃描，詳細稽核結果請參閱附件 Excel 檔案（每台主機各一個工作表）：</p>");
            html.append("<table border='1' cellpadding='8' cellspacing='0' style='border-collapse:collapse; font-family:Arial;'>");
            html.append("<tr style='background-color:#f2f2f2;'><th>主機</th><th>掃描時間</th><th>稽核項目數</th><th>合規</th><th>不合規</th></tr>");

            for (Map.Entry<String, List<AuditResultItem>> entry : hostResultsMap.entrySet()) {
                String hostName = entry.getKey();
                List<AuditResultItem> items = entry.getValue();
                long passCount = items.stream().filter(i -> i.isPass).count();
                long failCount = items.size() - passCount;

                html.append("<tr>");
                html.append("<td>").append(hostName).append("</td>");
                html.append("<td>").append(hostLogDateMap.get(hostName)).append("</td>");
                html.append("<td>").append(items.size()).append("</td>");
                html.append("<td style='color:green;'>").append(passCount).append("</td>");
                html.append(failCount > 0 ? "<td style='color:red;'>" : "<td>").append(failCount).append("</td>");
                html.append("</tr>");
            }
            html.append("</table>");

            Multipart multipart = new MimeMultipart();

            // HTML 內文
            BodyPart htmlPart = new MimeBodyPart();
            htmlPart.setContent(html.toString(), "text/html; charset=UTF-8");
            multipart.addBodyPart(htmlPart);

            // xlsx 附件
            sdf.applyPattern("yyyyMMdd_HHmmss");
            String attachmentName = "ComplianceReport_" + sdf.format(cal.getTime()) + ".xlsx";
            BodyPart xlsxPart = new MimeBodyPart();
            ByteArrayDataSource xlsxDataSource = new ByteArrayDataSource(xlsxBytes, "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");
            xlsxPart.setDataHandler(new javax.activation.DataHandler(xlsxDataSource));
            xlsxPart.setFileName(attachmentName);
            multipart.addBodyPart(xlsxPart);

            msg.setContent(multipart);
            Transport.send(msg); // 記得加上發送動作

            //logger.info("告警郵件已順利寄出！");
        } catch (Exception e) {
            //logger.log(Level.SEVERE, "郵件發送失敗", e);
        }
    }

    /**
     * 建立彙整報表 xlsx：第一個工作表為總覽，其後每台主機各自一個工作表。
     */
    private static byte[] buildReportWorkbook(Map<String, List<AuditResultItem>> hostResultsMap, Map<String, String> hostLogDateMap) throws IOException {
        try (Workbook workbook = new XSSFWorkbook()) {
            CellStyle headerStyle = workbook.createCellStyle();
            Font headerFont = workbook.createFont();
            headerFont.setBold(true);
            headerStyle.setFont(headerFont);
            headerStyle.setFillForegroundColor(IndexedColors.GREY_25_PERCENT.getIndex());
            headerStyle.setFillPattern(FillPatternType.SOLID_FOREGROUND);

            CellStyle passStyle = workbook.createCellStyle();
            Font passFont = workbook.createFont();
            passFont.setColor(IndexedColors.GREEN.getIndex());
            passFont.setBold(true);
            passStyle.setFont(passFont);

            CellStyle failStyle = workbook.createCellStyle();
            Font failFont = workbook.createFont();
            failFont.setColor(IndexedColors.RED.getIndex());
            failFont.setBold(true);
            failStyle.setFont(failFont);

            writeOverviewSheet(workbook, hostResultsMap, hostLogDateMap, headerStyle, passStyle, failStyle);

            Set<String> usedSheetNames = new HashSet<>();
            usedSheetNames.add("總覽");
            for (Map.Entry<String, List<AuditResultItem>> entry : hostResultsMap.entrySet()) {
                writeHostSheet(workbook, entry.getKey(), entry.getValue(), usedSheetNames, headerStyle, passStyle, failStyle);
            }

            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            workbook.write(bos);
            return bos.toByteArray();
        }
    }

    private static void writeOverviewSheet(Workbook workbook, Map<String, List<AuditResultItem>> hostResultsMap, Map<String, String> hostLogDateMap,
                                            CellStyle headerStyle, CellStyle passStyle, CellStyle failStyle) {
        Sheet sheet = workbook.createSheet("總覽");
        String[] headers = {"主機", "掃描時間", "稽核項目數", "合規", "不合規"};
        Row headerRow = sheet.createRow(0);
        for (int c = 0; c < headers.length; c++) {
            Cell cell = headerRow.createCell(c);
            cell.setCellValue(headers[c]);
            cell.setCellStyle(headerStyle);
        }

        int rowIdx = 1;
        for (Map.Entry<String, List<AuditResultItem>> entry : hostResultsMap.entrySet()) {
            String hostName = entry.getKey();
            List<AuditResultItem> items = entry.getValue();
            long passCount = items.stream().filter(i -> i.isPass).count();
            long failCount = items.size() - passCount;

            Row row = sheet.createRow(rowIdx++);
            row.createCell(0).setCellValue(hostName);
            row.createCell(1).setCellValue(hostLogDateMap.get(hostName));
            row.createCell(2).setCellValue(items.size());

            Cell passCell = row.createCell(3);
            passCell.setCellValue(passCount);
            passCell.setCellStyle(passStyle);

            Cell failCell = row.createCell(4);
            failCell.setCellValue(failCount);
            if (failCount > 0) {
                failCell.setCellStyle(failStyle);
            }
        }

        for (int c = 0; c < headers.length; c++) {
            sheet.autoSizeColumn(c);
        }
        sheet.createFreezePane(0, 1);
    }

    private static void writeHostSheet(Workbook workbook, String hostName, List<AuditResultItem> items, Set<String> usedSheetNames,
                                        CellStyle headerStyle, CellStyle passStyle, CellStyle failStyle) {
        Sheet sheet = workbook.createSheet(sanitizeSheetName(hostName, usedSheetNames));
        String[] headers = {"模組", "稽核項目", "當前實際值", "標準期望值", "狀態", "說明與告警"};
        Row headerRow = sheet.createRow(0);
        for (int c = 0; c < headers.length; c++) {
            Cell cell = headerRow.createCell(c);
            cell.setCellValue(headers[c]);
            cell.setCellStyle(headerStyle);
        }

        int rowIdx = 1;
        for (AuditResultItem item : items) {
            Row row = sheet.createRow(rowIdx++);
            row.createCell(0).setCellValue(item.category);
            row.createCell(1).setCellValue(item.ruleName);
            row.createCell(2).setCellValue(item.actualValue);
            row.createCell(3).setCellValue(item.expectedDisplay);

            Cell statusCell = row.createCell(4);
            statusCell.setCellValue(item.isPass ? "PASS" : "FAIL");
            statusCell.setCellStyle(item.isPass ? passStyle : failStyle);

            row.createCell(5).setCellValue(item.message);
        }

        for (int c = 0; c < headers.length; c++) {
            sheet.autoSizeColumn(c);
        }
        sheet.createFreezePane(0, 1);
    }

    /**
     * Excel 工作表名稱限制：不可包含 \ / ? * [ ] :、長度上限 31、且不可重複。
     */
    private static String sanitizeSheetName(String hostName, Set<String> usedSheetNames) {
        String base = hostName == null ? "UnknownHost" : hostName.replaceAll("[\\\\/?*\\[\\]:]", "_");
        if (base.isEmpty()) {
            base = "UnknownHost";
        }
        if (base.length() > 31) {
            base = base.substring(0, 31);
        }

        String candidate = base;
        int suffix = 1;
        while (!usedSheetNames.add(candidate)) {
            String suffixStr = "_" + suffix++;
            int maxBaseLen = 31 - suffixStr.length();
            candidate = (base.length() > maxBaseLen ? base.substring(0, maxBaseLen) : base) + suffixStr;
        }
        return candidate;
    }

    private List<Map<String, String>> fetchActiveRules(Connection conn) throws SQLException {
        List<Map<String, String>> list = new ArrayList<>();
        String sql = "SELECT Category, RuleName, JsonPath, Operator, ExpectedValue1, ExpectedValue2, TargetHosts, ErrorMessage " +
                     "FROM dbo.ComplianceRules WHERE IsActive = 1";
        try (PreparedStatement pstmt = conn.prepareStatement(sql);
             ResultSet rs = pstmt.executeQuery()) {
            while (rs.next()) {
                Map<String, String> map = new HashMap<>();
                map.put("Category", rs.getString("Category"));
                map.put("RuleName", rs.getString("RuleName"));
                map.put("JsonPath", rs.getString("JsonPath"));
                map.put("Operator", rs.getString("Operator"));
                map.put("ExpectedValue1", rs.getString("ExpectedValue1"));
                map.put("ExpectedValue2", rs.getString("ExpectedValue2"));
                map.put("TargetHosts", rs.getString("TargetHosts"));
                map.put("ErrorMessage", rs.getString("ErrorMessage"));
                list.add(map);
            }
        }
        return list;
    }
/*
    private void updateLogStatus(Connection conn, int id, int status, String errorMsg) throws SQLException {
        String sql = "UPDATE dbo.RawLogLanding SET isprocessed = ?, processerror = ?, processedat = GETDATE() WHERE id = ?";
        try (PreparedStatement pstmt = conn.prepareStatement(sql)) {
            pstmt.setInt(1, status);
            pstmt.setString(2, errorMsg);
            pstmt.setInt(3, id);
            pstmt.executeUpdate();
        }
    }
*/
    // 稽核結果內部類別
    private static class AuditResultItem {
        String category;
        String ruleName;
        String actualValue;
        String expectedDisplay;
        boolean isPass;
        String message;

        public AuditResultItem(String category, String ruleName, String actualValue, String expectedDisplay, boolean isPass, String message) {
            this.category = category;
            this.ruleName = ruleName;
            this.actualValue = actualValue;
            this.expectedDisplay = expectedDisplay;
            this.isPass = isPass;
            this.message = message;
        }
    }
}
