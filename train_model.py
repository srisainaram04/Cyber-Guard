"""
Advanced ML Model Training for Cyber Guard
Implements ensemble methods with hyperparameter tuning
"""

import numpy as np
import pandas as pd
import joblib
from sklearn.model_selection import train_test_split, GridSearchCV, cross_val_score
from sklearn.ensemble import (
    RandomForestClassifier, 
    GradientBoostingClassifier,
    AdaBoostClassifier,
    VotingClassifier,
    StackingClassifier
)
from sklearn.tree import DecisionTreeClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.svm import SVC
from sklearn.metrics import (
    accuracy_score, 
    precision_score, 
    recall_score, 
    f1_score,
    confusion_matrix,
    classification_report,
    roc_auc_score,
    roc_curve
)
from sklearn.preprocessing import StandardScaler
from imblearn.over_sampling import SMOTE
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime
import warnings
warnings.filterwarnings('ignore')


class MalwareDetectionTrainer:
    """Advanced training pipeline for malware detection"""
    
    def __init__(self, data_path=None):
        self.data_path = data_path
        self.models = {}
        self.best_model = None
        self.scaler = StandardScaler()
        self.feature_names = None
        
    def load_data(self, X=None, y=None):
        """Load and prepare data"""
        if X is not None and y is not None:
            self.X = X
            self.y = y
        elif self.data_path:
            # Load from CSV
            df = pd.read_csv(self.data_path)
            self.y = df['is_malware']
            self.X = df.drop('is_malware', axis=1)
            self.feature_names = list(self.X.columns)
        else:
            raise ValueError("No data provided")
        
        print(f"Dataset loaded: {self.X.shape[0]} samples, {self.X.shape[1]} features")
        print(f"Malware samples: {sum(self.y == 1)} ({sum(self.y == 1)/len(self.y)*100:.2f}%)")
        print(f"Benign samples: {sum(self.y == 0)} ({sum(self.y == 0)/len(self.y)*100:.2f}%)")
        
    def preprocess_data(self, test_size=0.2, use_smote=True):
        """Preprocess and split data"""
        # Split data
        self.X_train, self.X_test, self.y_train, self.y_test = train_test_split(
            self.X, self.y, test_size=test_size, random_state=42, stratify=self.y
        )
        
        # Scale features
        self.X_train_scaled = self.scaler.fit_transform(self.X_train)
        self.X_test_scaled = self.scaler.transform(self.X_test)
        
        # Handle class imbalance with SMOTE
        if use_smote:
            smote = SMOTE(random_state=42)
            self.X_train_scaled, self.y_train = smote.fit_resample(
                self.X_train_scaled, self.y_train
            )
            print(f"After SMOTE - Training samples: {len(self.y_train)}")
        
    def train_random_forest(self, tune_hyperparams=True):
        """Train Random Forest with optional hyperparameter tuning"""
        print("\n" + "="*60)
        print("Training Random Forest Classifier")
        print("="*60)
        
        if tune_hyperparams:
            param_grid = {
                'n_estimators': [100, 200, 300],
                'max_depth': [10, 20, 30, None],
                'min_samples_split': [2, 5, 10],
                'min_samples_leaf': [1, 2, 4]
            }
            
            rf = RandomForestClassifier(random_state=42)
            grid_search = GridSearchCV(
                rf, param_grid, cv=5, scoring='f1', n_jobs=-1, verbose=1
            )
            grid_search.fit(self.X_train_scaled, self.y_train)
            
            self.models['random_forest'] = grid_search.best_estimator_
            print(f"Best parameters: {grid_search.best_params_}")
        else:
            self.models['random_forest'] = RandomForestClassifier(
                n_estimators=200,
                max_depth=20,
                min_samples_split=5,
                random_state=42,
                n_jobs=-1
            )
            self.models['random_forest'].fit(self.X_train_scaled, self.y_train)
        
        self._evaluate_model('random_forest')
        
    def train_gradient_boosting(self):
        """Train Gradient Boosting Classifier"""
        print("\n" + "="*60)
        print("Training Gradient Boosting Classifier")
        print("="*60)
        
        self.models['gradient_boosting'] = GradientBoostingClassifier(
            n_estimators=200,
            learning_rate=0.1,
            max_depth=7,
            random_state=42
        )
        self.models['gradient_boosting'].fit(self.X_train_scaled, self.y_train)
        self._evaluate_model('gradient_boosting')
        
    def train_adaboost(self):
        """Train AdaBoost Classifier"""
        print("\n" + "="*60)
        print("Training AdaBoost Classifier")
        print("="*60)
        
        base_estimator = DecisionTreeClassifier(max_depth=5, random_state=42)
        self.models['adaboost'] = AdaBoostClassifier(
            base_estimator=base_estimator,
            n_estimators=100,
            learning_rate=1.0,
            random_state=42
        )
        self.models['adaboost'].fit(self.X_train_scaled, self.y_train)
        self._evaluate_model('adaboost')
        
    def train_svm(self):
        """Train Support Vector Machine"""
        print("\n" + "="*60)
        print("Training SVM Classifier")
        print("="*60)
        
        self.models['svm'] = SVC(
            kernel='rbf',
            C=10,
            gamma='scale',
            probability=True,
            random_state=42
        )
        self.models['svm'].fit(self.X_train_scaled, self.y_train)
        self._evaluate_model('svm')
        
    def train_voting_ensemble(self):
        """Train Voting Classifier ensemble"""
        print("\n" + "="*60)
        print("Training Voting Ensemble")
        print("="*60)
        
        estimators = [
            ('rf', self.models.get('random_forest', RandomForestClassifier(n_estimators=100, random_state=42))),
            ('gb', self.models.get('gradient_boosting', GradientBoostingClassifier(n_estimators=100, random_state=42))),
            ('ada', self.models.get('adaboost', AdaBoostClassifier(n_estimators=100, random_state=42)))
        ]
        
        self.models['voting'] = VotingClassifier(
            estimators=estimators,
            voting='soft'
        )
        self.models['voting'].fit(self.X_train_scaled, self.y_train)
        self._evaluate_model('voting')
        
    def train_stacking_ensemble(self):
        """Train Stacking Classifier ensemble"""
        print("\n" + "="*60)
        print("Training Stacking Ensemble")
        print("="*60)
        
        estimators = [
            ('rf', RandomForestClassifier(n_estimators=100, random_state=42)),
            ('gb', GradientBoostingClassifier(n_estimators=100, random_state=42)),
            ('ada', AdaBoostClassifier(n_estimators=100, random_state=42))
        ]
        
        self.models['stacking'] = StackingClassifier(
            estimators=estimators,
            final_estimator=LogisticRegression(),
            cv=5
        )
        self.models['stacking'].fit(self.X_train_scaled, self.y_train)
        self._evaluate_model('stacking')
        
    def _evaluate_model(self, model_name):
        """Evaluate model performance"""
        model = self.models[model_name]
        
        # Predictions
        y_pred = model.predict(self.X_test_scaled)
        y_pred_proba = model.predict_proba(self.X_test_scaled)[:, 1]
        
        # Metrics
        accuracy = accuracy_score(self.y_test, y_pred)
        precision = precision_score(self.y_test, y_pred)
        recall = recall_score(self.y_test, y_pred)
        f1 = f1_score(self.y_test, y_pred)
        roc_auc = roc_auc_score(self.y_test, y_pred_proba)
        
        print(f"\n{model_name.upper()} Results:")
        print(f"Accuracy:  {accuracy:.4f}")
        print(f"Precision: {precision:.4f}")
        print(f"Recall:    {recall:.4f}")
        print(f"F1 Score:  {f1:.4f}")
        print(f"ROC AUC:   {roc_auc:.4f}")
        
        # Confusion Matrix
        cm = confusion_matrix(self.y_test, y_pred)
        print(f"\nConfusion Matrix:")
        print(f"TN: {cm[0,0]:4d}  FP: {cm[0,1]:4d}")
        print(f"FN: {cm[1,0]:4d}  TP: {cm[1,1]:4d}")
        
        # Store metrics
        self.models[f'{model_name}_metrics'] = {
            'accuracy': accuracy,
            'precision': precision,
            'recall': recall,
            'f1': f1,
            'roc_auc': roc_auc,
            'confusion_matrix': cm.tolist()
        }
        
    def compare_models(self):
        """Compare all trained models"""
        print("\n" + "="*60)
        print("MODEL COMPARISON")
        print("="*60)
        
        comparison = []
        for model_name in self.models:
            if not model_name.endswith('_metrics'):
                metrics = self.models.get(f'{model_name}_metrics', {})
                if metrics:
                    comparison.append({
                        'Model': model_name,
                        'Accuracy': metrics['accuracy'],
                        'Precision': metrics['precision'],
                        'Recall': metrics['recall'],
                        'F1': metrics['f1'],
                        'ROC AUC': metrics['roc_auc']
                    })
        
        df_comparison = pd.DataFrame(comparison)
        df_comparison = df_comparison.sort_values('F1', ascending=False)
        print(df_comparison.to_string(index=False))
        
        # Select best model based on F1 score
        best_model_name = df_comparison.iloc[0]['Model']
        self.best_model = self.models[best_model_name]
        print(f"\n🏆 Best Model: {best_model_name}")
        
        return df_comparison
        
    def plot_feature_importance(self, top_n=20):
        """Plot feature importance for tree-based models"""
        if hasattr(self.best_model, 'feature_importances_'):
            importances = self.best_model.feature_importances_
            
            if self.feature_names:
                features_df = pd.DataFrame({
                    'feature': self.feature_names,
                    'importance': importances
                }).sort_values('importance', ascending=False).head(top_n)
                
                plt.figure(figsize=(10, 8))
                sns.barplot(data=features_df, y='feature', x='importance')
                plt.title(f'Top {top_n} Most Important Features')
                plt.xlabel('Importance')
                plt.tight_layout()
                plt.savefig('feature_importance.png', dpi=300)
                print(f"\n✓ Feature importance plot saved to 'feature_importance.png'")
                
    def plot_roc_curves(self):
        """Plot ROC curves for all models"""
        plt.figure(figsize=(10, 8))
        
        for model_name in self.models:
            if not model_name.endswith('_metrics'):
                model = self.models[model_name]
                if hasattr(model, 'predict_proba'):
                    y_pred_proba = model.predict_proba(self.X_test_scaled)[:, 1]
                    fpr, tpr, _ = roc_curve(self.y_test, y_pred_proba)
                    auc = roc_auc_score(self.y_test, y_pred_proba)
                    plt.plot(fpr, tpr, label=f'{model_name} (AUC={auc:.3f})')
        
        plt.plot([0, 1], [0, 1], 'k--', label='Random')
        plt.xlabel('False Positive Rate')
        plt.ylabel('True Positive Rate')
        plt.title('ROC Curves - Model Comparison')
        plt.legend()
        plt.grid(True, alpha=0.3)
        plt.tight_layout()
        plt.savefig('roc_curves.png', dpi=300)
        print(f"✓ ROC curves saved to 'roc_curves.png'")
        
    def save_model(self, filename='ensemble_model.pkl'):
        """Save the best model"""
        if self.best_model is None:
            print("No model to save. Train models first.")
            return
        
        model_package = {
            'model': self.best_model,
            'scaler': self.scaler,
            'feature_names': self.feature_names,
            'timestamp': datetime.now().isoformat()
        }
        
        joblib.dump(model_package, filename)
        print(f"\n✓ Model saved to '{filename}'")
        
    def train_all(self, tune_rf=False):
        """Train all models in sequence"""
        self.train_random_forest(tune_hyperparams=tune_rf)
        self.train_gradient_boosting()
        self.train_adaboost()
        self.train_voting_ensemble()
        self.train_stacking_ensemble()
        
        comparison = self.compare_models()
        return comparison


def create_sample_dataset():
    """Create a sample dataset for demonstration"""
    np.random.seed(42)
    
    # Generate synthetic features
    n_samples = 5000
    n_malware = 2000
    n_benign = n_samples - n_malware
    
    # Malware samples (higher entropy, more suspicious features)
    malware_features = {
        'NumSections': np.random.randint(3, 10, n_malware),
        'AvgSectionEntropy': np.random.uniform(6.5, 8.0, n_malware),
        'NumberOfImports': np.random.randint(50, 300, n_malware),
        'SuspiciousAPICalls': np.random.randint(3, 20, n_malware),
        'FileSize': np.random.randint(100000, 5000000, n_malware),
        'SizeOfCode': np.random.randint(50000, 2000000, n_malware),
    }
    
    # Benign samples (lower entropy, fewer suspicious features)
    benign_features = {
        'NumSections': np.random.randint(2, 6, n_benign),
        'AvgSectionEntropy': np.random.uniform(4.0, 6.5, n_benign),
        'NumberOfImports': np.random.randint(10, 100, n_benign),
        'SuspiciousAPICalls': np.random.randint(0, 3, n_benign),
        'FileSize': np.random.randint(50000, 2000000, n_benign),
        'SizeOfCode': np.random.randint(20000, 1000000, n_benign),
    }
    
    # Combine
    X_malware = pd.DataFrame(malware_features)
    X_benign = pd.DataFrame(benign_features)
    
    X = pd.concat([X_malware, X_benign], ignore_index=True)
    y = np.array([1]*n_malware + [0]*n_benign)
    
    # Shuffle
    indices = np.random.permutation(len(X))
    X = X.iloc[indices].reset_index(drop=True)
    y = y[indices]
    
    return X, y


if __name__ == '__main__':
    print("="*60)
    print("CYBER GUARD - ML MODEL TRAINING")
    print("="*60)
    
    # Create sample dataset (replace with your actual data)
    print("\nCreating sample dataset...")
    X, y = create_sample_dataset()
    
    # Initialize trainer
    trainer = MalwareDetectionTrainer()
    trainer.load_data(X, y)
    
    # Preprocess
    print("\nPreprocessing data...")
    trainer.preprocess_data(use_smote=True)
    
    # Train all models
    print("\nTraining models...")
    comparison = trainer.train_all(tune_rf=False)
    
    # Visualizations
    print("\nGenerating visualizations...")
    trainer.plot_feature_importance()
    trainer.plot_roc_curves()
    
    # Save best model
    trainer.save_model('models/ensemble_model.pkl')
    
    print("\n" + "="*60)
    print("TRAINING COMPLETE!")
    print("="*60)
