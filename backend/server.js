require("dotenv").config();

const express = require("express");
const sqlite3 = require("sqlite3").verbose();
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;
const SECRET = process.env.SECRET;

app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

const db = new sqlite3.Database("./petshop.db");

db.serialize(() => {
    db.run(`
        CREATE TABLE IF NOT EXISTS usuarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT UNIQUE,
            senha TEXT
        )
    `);

    db.run(`
        CREATE TABLE IF NOT EXISTS pets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nome TEXT NOT NULL,
            tipo TEXT NOT NULL,
            dono TEXT NOT NULL
        )
    `);

    db.run(`
        CREATE TABLE IF NOT EXISTS agendamentos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            pet_nome TEXT NOT NULL,
            servico TEXT NOT NULL,
            data TEXT NOT NULL,
            horario TEXT NOT NULL,
            observacao TEXT,
            status TEXT NOT NULL DEFAULT 'Agendado'
        )
    `);

    db.run(
        "ALTER TABLE agendamentos ADD COLUMN status TEXT NOT NULL DEFAULT 'Agendado'",
        () => {}
    );
});

app.get("/", (req, res) => {
    res.sendFile(path.join(__dirname, "public", "index.html"));
});

app.post("/register", async (req, res) => {
    try {
        const { email, senha } = req.body;

        if (!email || !senha) {
            return res.status(400).json({ message: "Preencha email e senha" });
        }

        const hash = await bcrypt.hash(senha, 10);

        db.run(
            "INSERT INTO usuarios (email, senha) VALUES (?, ?)",
            [email, hash],
            function (err) {
                if (err) {
                    if (err.message.includes("UNIQUE")) {
                        return res.status(400).json({ message: "Email já cadastrado" });
                    }
                    return res.status(500).json({ message: "Erro ao cadastrar usuário" });
                }

                res.json({ message: "Usuário criado com sucesso!" });
            }
        );
    } catch (error) {
        res.status(500).json({ message: "Erro interno no servidor" });
    }
});

app.post("/login", (req, res) => {
    const { email, senha } = req.body;

    if (!email || !senha) {
        return res.status(400).json({ message: "Preencha email e senha" });
    }

    db.get("SELECT * FROM usuarios WHERE email = ?", [email], async (err, user) => {
        if (err) {
            return res.status(500).json({ message: "Erro no servidor" });
        }

        if (!user) {
            return res.status(404).json({ message: "Usuário não encontrado" });
        }

        const senhaValida = await bcrypt.compare(senha, user.senha);

        if (!senhaValida) {
            return res.status(401).json({ message: "Senha incorreta" });
        }

        const token = jwt.sign(
            { id: user.id, email: user.email },
            SECRET,
            { expiresIn: "1h" }
        );

        res.json({ message: "Login realizado com sucesso!", token });
    });
});

function verificarToken(req, res, next) {
    const token = req.headers.authorization;

    if (!token) {
        return res.status(401).json({ message: "Acesso negado" });
    }

    try {
        jwt.verify(token, SECRET);
        next();
    } catch {
        res.status(401).json({ message: "Token inválido" });
    }
}

app.post("/pets", verificarToken, (req, res) => {
    const { nome, tipo, dono } = req.body;

    if (!nome || !tipo || !dono) {
        return res.status(400).json({ message: "Preencha nome, tipo e dono" });
    }

    db.run(
        "INSERT INTO pets (nome, tipo, dono) VALUES (?, ?, ?)",
        [nome, tipo, dono],
        function (err) {
            if (err) {
                return res.status(500).json({ message: "Erro ao cadastrar pet" });
            }

            res.json({ message: "Pet cadastrado com sucesso!" });
        }
    );
});

app.get("/pets", verificarToken, (req, res) => {
    db.all("SELECT * FROM pets ORDER BY id DESC", [], (err, rows) => {
        if (err) {
            return res.status(500).json({ message: "Erro ao buscar pets" });
        }

        res.json(rows);
    });
});

app.put("/pets/:id", verificarToken, (req, res) => {
    const { nome, tipo, dono } = req.body;
    const { id } = req.params;

    if (!nome || !tipo || !dono) {
        return res.status(400).json({ message: "Preencha nome, tipo e dono" });
    }

    db.run(
        "UPDATE pets SET nome = ?, tipo = ?, dono = ? WHERE id = ?",
        [nome, tipo, dono, id],
        function (err) {
            if (err) {
                return res.status(500).json({ message: "Erro ao atualizar pet" });
            }

            if (this.changes === 0) {
                return res.status(404).json({ message: "Pet não encontrado" });
            }

            res.json({ message: "Pet atualizado com sucesso!" });
        }
    );
});

app.delete("/pets/:id", verificarToken, (req, res) => {
    db.run("DELETE FROM pets WHERE id = ?", [req.params.id], function (err) {
        if (err) {
            return res.status(500).json({ message: "Erro ao deletar pet" });
        }

        if (this.changes === 0) {
            return res.status(404).json({ message: "Pet não encontrado" });
        }

        res.json({ message: "Pet deletado com sucesso!" });
    });
});

app.post("/agendamentos", verificarToken, (req, res) => {
    const { pet_nome, servico, data, horario, observacao, status } = req.body;

    if (!pet_nome || !servico || !data || !horario) {
        return res.status(400).json({ message: "Preencha pet, serviço, data e horário" });
    }

    db.run(
        "INSERT INTO agendamentos (pet_nome, servico, data, horario, observacao, status) VALUES (?, ?, ?, ?, ?, ?)",
        [pet_nome, servico, data, horario, observacao || "", status || "Agendado"],
        function (err) {
            if (err) {
                return res.status(500).json({ message: "Erro ao cadastrar agendamento" });
            }

            res.json({ message: "Agendamento criado com sucesso!" });
        }
    );
});

app.get("/agendamentos", verificarToken, (req, res) => {
    db.all(
        "SELECT * FROM agendamentos ORDER BY data ASC, horario ASC",
        [],
        (err, rows) => {
            if (err) {
                return res.status(500).json({ message: "Erro ao buscar agendamentos" });
            }

            res.json(rows);
        }
    );
});

app.put("/agendamentos/:id/status", verificarToken, (req, res) => {
    const { status } = req.body;
    const { id } = req.params;

    if (!status) {
        return res.status(400).json({ message: "Status é obrigatório" });
    }

    db.run(
        "UPDATE agendamentos SET status = ? WHERE id = ?",
        [status, id],
        function (err) {
            if (err) {
                return res.status(500).json({ message: "Erro ao atualizar status" });
            }

            if (this.changes === 0) {
                return res.status(404).json({ message: "Agendamento não encontrado" });
            }

            res.json({ message: "Status atualizado com sucesso!" });
        }
    );
});

app.delete("/agendamentos/:id", verificarToken, (req, res) => {
    db.run(
        "DELETE FROM agendamentos WHERE id = ?",
        [req.params.id],
        function (err) {
            if (err) {
                return res.status(500).json({ message: "Erro ao excluir agendamento" });
            }

            if (this.changes === 0) {
                return res.status(404).json({ message: "Agendamento não encontrado" });
            }

            res.json({ message: "Agendamento excluído com sucesso!" });
        }
    );
});

app.listen(PORT, () => {
    console.log(`Servidor rodando em http://127.0.0.1:${PORT}`);
});