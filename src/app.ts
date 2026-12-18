import express from 'express';
import path from 'path';
import cookieParser from 'cookie-parser';
import { runMigrations } from './db/migrations';
import authRoutes from './routes/auth';
import notesRoutes from './routes/notes';

const app = express();

runMigrations();

app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(cookieParser());
app.use(express.static(path.join(__dirname, '..', 'public')));

app.get('/', (_req, res) => {
  res.redirect('/notes');
});

app.use('/auth', authRoutes);
app.use('/notes', notesRoutes);

export default app;
